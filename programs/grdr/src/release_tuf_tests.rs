// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The release chain end to end: built unsigned, signed by the release signer and the rebuilder in
//! turn, then verified through the same `UpdateTrust` code the updater runs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use grdr_crypto::SigningKeypair;
use grdr_model::SigningKeypairExt as _;
use grdr_ports::dist::{DistManifest, DistSourceRole, load_embedded_dist_manifest};
use grdr_ports::dist_target::TargetFile;
use grdr_schema::limits::ReleaseTufLimits;
use grdr_update::{
    RootKeyRole, RootMetadata, SignedMetadata, TufRole, TufRootKind, UpdateError, canonical_sha256,
    sign_metadata,
};
use jiff::Timestamp;

use super::build::{BuildInput, Built, build_tree};
use super::check::{CheckInput, check_files_on_disk, check_tree};
use super::confirm::{Patience, is_transient_origin_error, open_origin, wait_until_served};
use super::input::{
    ManifestArtefact, RebuilderAttestation, ReleaseManifest, read_attestation, read_manifest,
    read_project_root,
};
use super::sign::{ApprovedTargets, SignContext, read_digest_list, sign_role};
use super::tree::{PublishStage, PublishedVersions, RoleFile, TufTree};
use super::{ReleaseTufError, SignedRole};
use crate::airgap::AirgapCliError;
use crate::airgap::airgap_mirror_origin::{MirrorHttpPolicy, MirrorOrigin};

const VERSION: &str = "1.2.3";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("grdr-release-tuf-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The ten custodian keys of the project root: root, targets and binaries twice, the rest once.
struct Custodians {
    root: [SigningKeypair; 2],
    targets: [SigningKeypair; 2],
    binaries: [SigningKeypair; 2],
    snapshot: SigningKeypair,
    timestamp: SigningKeypair,
}

fn key() -> SigningKeypair {
    SigningKeypair::generate().unwrap()
}

impl Custodians {
    fn new() -> Self {
        Self {
            root: [key(), key()],
            targets: [key(), key()],
            binaries: [key(), key()],
            snapshot: key(),
            timestamp: key(),
        }
    }

    fn root(&self) -> SignedMetadata<RootMetadata> {
        let all = [
            (TufRole::Root, vec![&self.root[0], &self.root[1]]),
            (TufRole::Targets, vec![&self.targets[0], &self.targets[1]]),
            (
                TufRole::Binaries,
                vec![&self.binaries[0], &self.binaries[1]],
            ),
            (TufRole::Snapshot, vec![&self.snapshot]),
            (TufRole::Timestamp, vec![&self.timestamp]),
        ];
        let mut keys = BTreeMap::new();
        let mut roles = BTreeMap::new();
        for (role, signers) in all {
            for signer in &signers {
                keys.insert(signer.key_id().to_owned(), signer.public_info());
            }
            roles.insert(
                role,
                RootKeyRole {
                    key_ids: signers.iter().map(|s| s.key_id().to_owned()).collect(),
                    threshold: u32::try_from(signers.len()).unwrap(),
                },
            );
        }
        let root = RootMetadata {
            root_kind: TufRootKind::Project,
            version: 1,
            expires: "2099-01-01T00:00:00Z".parse().unwrap(),
            keys,
            roles,
            consistent_snapshot: None,
        };
        sign_metadata(root, &[&self.root[0], &self.root[1]]).unwrap()
    }
}

struct Release {
    manifest: ReleaseManifest,
    attestation: RebuilderAttestation,
    files: BTreeMap<String, Vec<u8>>,
    dist: DistManifest,
    limits: ReleaseTufLimits,
    namespace: String,
}

fn target_artefact(
    dist: &DistManifest,
    namespace: &str,
    name: &str,
    os: &str,
    arch: &str,
    bytes: &[u8],
) -> ManifestArtefact {
    let sha256 = canonical_sha256(bytes);
    let source = dist
        .updates
        .sources
        .iter()
        .find(|s| s.role == DistSourceRole::Targets)
        .unwrap();
    let uri = source
        .target_url(&TargetFile {
            namespace,
            version: VERSION,
            os,
            arch,
            component: "grdr-endpoint",
            sha256: &sha256,
            file: name,
        })
        .unwrap()
        .unwrap();
    ManifestArtefact {
        name: name.to_owned(),
        os: os.to_owned(),
        arch: arch.to_owned(),
        uri,
        sha256,
        size_bytes: u64::try_from(bytes.len()).unwrap(),
        binaries_target: true,
        component: Some("grdr-endpoint".to_owned()),
    }
}

/// Two Linux archives the rebuilder reproduced, a Windows archive it did not, and an SBOM.
fn release() -> Release {
    let dist = load_embedded_dist_manifest().unwrap();
    let namespace = grdr_schema::brand::embedded()
        .unwrap()
        .identity
        .namespace
        .clone();
    let mut files = BTreeMap::new();
    let mut artefacts = Vec::new();
    for (name, os, arch) in [
        (
            "grdr-1.2.3-x86_64-unknown-linux-musl-user.tar.zst",
            "linux",
            "x86_64",
        ),
        (
            "grdr-1.2.3-aarch64-unknown-linux-musl-user.tar.zst",
            "linux",
            "aarch64",
        ),
        (
            "grdr-1.2.3-x86_64-pc-windows-msvc-user.zip",
            "windows",
            "x86_64",
        ),
    ] {
        let bytes = format!("archive bytes of {name}").into_bytes();
        artefacts.push(target_artefact(&dist, &namespace, name, os, arch, &bytes));
        files.insert(name.to_owned(), bytes);
    }
    let sbom = b"{}".to_vec();
    artefacts.push(ManifestArtefact {
        name: "grdr-1.2.3-x86_64-unknown-linux-musl-user.cdx.json".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        uri: String::new(),
        sha256: canonical_sha256(&sbom),
        size_bytes: 2,
        binaries_target: false,
        component: None,
    });
    let reproduced: BTreeMap<String, String> = artefacts
        .iter()
        .filter(|a| a.os == "linux")
        .map(|a| (a.name.clone(), a.sha256.clone()))
        .collect();
    Release {
        manifest: ReleaseManifest {
            bundle_version: VERSION.into(),
            artefacts,
        },
        attestation: RebuilderAttestation {
            bundle_version: VERSION.into(),
            rebuilder_verified: true,
            assets: reproduced,
        },
        files,
        dist,
        limits: grdr_schema::limits::embedded_limits()
            .unwrap()
            .release_tuf
            .clone(),
        namespace,
    }
}

fn build(
    release: &Release,
    custodians: &Custodians,
    previous: Option<PublishedVersions>,
) -> Result<Built, ReleaseTufError> {
    build_tree(&BuildInput {
        manifest: &release.manifest,
        attestation: &release.attestation,
        root: &custodians.root().signed,
        previous,
        limits: &release.limits,
        payload_type: &release.dist.signing.binary_manifest_payload_type,
        now: Timestamp::now(),
    })
}

fn approved(release: &Release) -> ApprovedTargets {
    ApprovedTargets {
        assets: release
            .manifest
            .artefacts
            .iter()
            .map(|a| (a.name.clone(), a.sha256.clone()))
            .collect(),
        bundle_version: Some(release.manifest.bundle_version.clone()),
    }
}

fn sign_with(
    tree: &mut TufTree,
    c: &Custodians,
    release: &Release,
    key: &SigningKeypair,
    role: SignedRole,
    approved: Option<&ApprovedTargets>,
    previous: Option<PublishedVersions>,
) -> Result<usize, ReleaseTufError> {
    let root = c.root().signed;
    let ctx = SignContext {
        root: &root,
        previous,
        limits: &release.limits,
        payload_type: &release.dist.signing.binary_manifest_payload_type,
        now: Timestamp::now(),
    };
    sign_role(tree, &ctx, key, role, approved)
}

/// The release signer's roles, then the rebuilder's: the order the two jobs run in.
fn sign_both_environments(tree: &mut TufTree, c: &Custodians, release: &Release) {
    let approved = approved(release);
    sign_with(
        tree,
        c,
        release,
        &c.binaries[0],
        SignedRole::Binaries,
        Some(&approved),
        None,
    )
    .unwrap();
    sign_with(
        tree,
        c,
        release,
        &c.targets[0],
        SignedRole::Targets,
        None,
        None,
    )
    .unwrap();
    sign_with(
        tree,
        c,
        release,
        &c.snapshot,
        SignedRole::Snapshot,
        None,
        None,
    )
    .unwrap();
    sign_with(
        tree,
        c,
        release,
        &c.timestamp,
        SignedRole::Timestamp,
        None,
        None,
    )
    .unwrap();
    let reproduced = ApprovedTargets {
        assets: release.attestation.assets.clone(),
        bundle_version: Some(release.attestation.bundle_version.clone()),
    };
    sign_with(
        tree,
        c,
        release,
        &c.binaries[1],
        SignedRole::Binaries,
        Some(&reproduced),
        None,
    )
    .unwrap();
    sign_with(
        tree,
        c,
        release,
        &c.targets[1],
        SignedRole::Targets,
        None,
        None,
    )
    .unwrap();
}

fn check(
    tree: &TufTree,
    c: &Custodians,
    release: &Release,
    previous: Option<PublishedVersions>,
    targets_dir: Option<&Path>,
) -> Result<(), ReleaseTufError> {
    check_tree(&CheckInput {
        tree,
        root: &c.root(),
        previous,
        manifest: Some(&release.manifest),
        attestation: Some(&release.attestation),
        targets_dir,
        limits: &release.limits,
        dist: &release.dist,
        namespace: &release.namespace,
        now: Timestamp::now(),
    })
}

fn stage_target_files(release: &Release, tree: &TufTree, dir: &Path) {
    for (path, descriptor) in &tree.binaries.signed.targets {
        let name = path.rsplit('/').next().unwrap();
        let consistent =
            grdr_update::mirror::consistent_target_path(path, &descriptor.sha256).unwrap();
        let dest = dir.join(consistent);
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        std::fs::write(dest, &release.files[name]).unwrap();
    }
}

#[test]
fn a_tree_signed_by_both_environments_verifies_as_the_updater_verifies_it() {
    let (release, c) = (release(), Custodians::new());
    let mut built = build(&release, &c, None).unwrap();
    assert_eq!(built.tree.binaries.signed.targets.len(), 2);
    assert!(
        built
            .tree
            .binaries
            .signed
            .targets
            .keys()
            .all(|p| p.starts_with("binaries/linux/"))
    );
    sign_both_environments(&mut built.tree, &c, &release);

    let targets = TempDir::new();
    stage_target_files(&release, &built.tree, &targets.0);
    check(&built.tree, &c, &release, None, Some(&targets.0)).unwrap();

    let published = TempDir::new();
    built.tree.write(&published.0).unwrap();
    assert_eq!(TufTree::read(&published.0).unwrap(), built.tree);
    check_files_on_disk(&published.0, &built.tree).unwrap();
}

#[test]
fn the_release_that_the_rebuilder_did_not_reproduce_is_left_out_and_reported() {
    let (release, c) = (release(), Custodians::new());
    let built = build(&release, &c, None).unwrap();
    assert_eq!(built.skipped.len(), 1);
    assert_eq!(built.skipped[0].os, "windows");
    assert!(
        !built
            .tree
            .binaries
            .signed
            .targets
            .keys()
            .any(|p| p.contains("windows"))
    );

    let mut listed_anyway = release.attestation.clone();
    listed_anyway
        .assets
        .remove("grdr-1.2.3-aarch64-unknown-linux-musl-user.tar.zst");
    let mut signed = built.tree;
    sign_both_environments(&mut signed, &c, &release);
    let mut stricter = release;
    stricter.attestation = listed_anyway;
    let err = check(&signed, &c, &stricter, None, None).unwrap_err();
    assert!(err.to_string().contains("did not reproduce"), "{err}");
}

#[test]
fn a_target_signed_by_only_one_binaries_key_is_refused() {
    let (release, c) = (release(), Custodians::new());
    let mut built = build(&release, &c, None).unwrap();
    let approved = approved(&release);
    sign_with(
        &mut built.tree,
        &c,
        &release,
        &c.binaries[0],
        SignedRole::Binaries,
        Some(&approved),
        None,
    )
    .unwrap();
    sign_with(
        &mut built.tree,
        &c,
        &release,
        &c.targets[0],
        SignedRole::Targets,
        None,
        None,
    )
    .unwrap();
    sign_with(
        &mut built.tree,
        &c,
        &release,
        &c.targets[1],
        SignedRole::Targets,
        None,
        None,
    )
    .unwrap();
    sign_with(
        &mut built.tree,
        &c,
        &release,
        &c.snapshot,
        SignedRole::Snapshot,
        None,
        None,
    )
    .unwrap();
    sign_with(
        &mut built.tree,
        &c,
        &release,
        &c.timestamp,
        SignedRole::Timestamp,
        None,
        None,
    )
    .unwrap();
    let err = check(&built.tree, &c, &release, None, None).unwrap_err();
    assert!(
        matches!(
            err,
            ReleaseTufError::Update(UpdateError::InvalidSignature(_))
        ),
        "{err}"
    );

    let mut stripped = built.tree.clone();
    sign_with(
        &mut stripped,
        &c,
        &release,
        &c.binaries[1],
        SignedRole::Binaries,
        Some(&approved),
        None,
    )
    .unwrap();
    check(&stripped, &c, &release, None, None).unwrap();
    for envelope in stripped.envelopes.values_mut() {
        envelope.signatures.truncate(1);
    }
    assert!(check(&stripped, &c, &release, None, None).is_err());
}

#[test]
fn a_binaries_signature_removed_after_signing_is_refused() {
    let (release, c) = (release(), Custodians::new());
    let mut built = build(&release, &c, None).unwrap();
    sign_both_environments(&mut built.tree, &c, &release);
    built.tree.binaries.signatures.pop();
    assert!(check(&built.tree, &c, &release, None, None).is_err());
}

#[test]
fn a_version_that_is_not_higher_than_the_published_one_is_refused() {
    let (release, c) = (release(), Custodians::new());
    let mut first = build(&release, &c, None).unwrap();
    sign_both_environments(&mut first.tree, &c, &release);
    let published = TempDir::new();
    first.tree.write(&published.0).unwrap();
    let versions = PublishedVersions::read(&published.0).unwrap().unwrap();
    assert_eq!(
        versions,
        PublishedVersions {
            timestamp: 1,
            snapshot: 1,
            targets: 1,
            binaries: 1
        }
    );

    let mut next = build(&release, &c, Some(versions)).unwrap();
    assert_eq!(next.tree.binaries.signed.version, 2);
    assert_eq!(next.tree.timestamp.signed.version, 2);
    sign_both_environments(&mut next.tree, &c, &release);
    check(&next.tree, &c, &release, Some(versions), None).unwrap();

    let err = check(&first.tree, &c, &release, Some(versions), None).unwrap_err();
    assert!(
        matches!(err, ReleaseTufError::VersionNotHigher { published: 1, .. }),
        "{err}"
    );
    assert!(
        PublishedVersions::read(&TempDir::new().0)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_metadata_file_over_its_budget_makes_the_builder_fail() {
    let (release, c) = (release(), Custodians::new());
    for (file, tighten) in [
        (
            "timestamp.json",
            (|l: &mut ReleaseTufLimits| l.timestamp_max_bytes = 64) as fn(&mut ReleaseTufLimits),
        ),
        ("snapshot.json", |l| l.snapshot_max_bytes = 64),
        ("binaries.json", |l| l.binaries_max_bytes = 64),
        ("targets.json", |l| l.targets_max_bytes = 64),
    ] {
        let mut tight = release_clone(&release);
        tighten(&mut tight.limits);
        let err = build(&tight, &c, None).err().unwrap();
        assert!(
            matches!(&err, ReleaseTufError::Budget { file: f, .. } if f == file),
            "{file}: {err}"
        );
    }
    let mut built = build(&release, &c, None).unwrap();
    sign_both_environments(&mut built.tree, &c, &release);
    let mut tight = release_clone(&release);
    tight.limits.binaries_max_bytes = 64;
    let err = check(&built.tree, &c, &tight, None, None).unwrap_err();
    assert!(matches!(err, ReleaseTufError::Budget { .. }), "{err}");
}

fn release_clone(release: &Release) -> Release {
    Release {
        manifest: release.manifest.clone(),
        attestation: release.attestation.clone(),
        files: release.files.clone(),
        dist: release.dist.clone(),
        limits: release.limits.clone(),
        namespace: release.namespace.clone(),
    }
}

#[test]
fn a_key_signs_only_the_roles_the_root_names_it_for() {
    let (release, c) = (release(), Custodians::new());
    let mut built = build(&release, &c, None).unwrap();
    let approved = approved(&release);
    for (role, signer) in [
        (SignedRole::Targets, &c.binaries[0]),
        (SignedRole::Binaries, &c.targets[0]),
        (SignedRole::Snapshot, &c.timestamp),
        (SignedRole::Timestamp, &key()),
    ] {
        let err = sign_with(
            &mut built.tree,
            &c,
            &release,
            signer,
            role,
            Some(&approved),
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, ReleaseTufError::Refused(_)),
            "{role:?}: {err}"
        );
    }
}

#[test]
fn a_signer_signs_a_binaries_target_only_when_its_own_check_approved_it() {
    let (release, c) = (release(), Custodians::new());
    let mut built = build(&release, &c, None).unwrap();
    let none: Option<&ApprovedTargets> = None;
    assert!(matches!(
        sign_with(
            &mut built.tree,
            &c,
            &release,
            &c.binaries[0],
            SignedRole::Binaries,
            none,
            None,
        )
        .unwrap_err(),
        ReleaseTufError::Refused(_)
    ));
    let mut partial = approved(&release);
    let (withheld_path, withheld_desc) = built.tree.binaries.signed.targets.iter().next().unwrap();
    let withheld_name = withheld_path.rsplit('/').next().unwrap().to_owned();
    let withheld = withheld_desc.sha256.clone();
    partial.assets.remove(&withheld_name);
    let err = sign_with(
        &mut built.tree,
        &c,
        &release,
        &c.binaries[0],
        SignedRole::Binaries,
        Some(&partial),
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains(&withheld), "{err}");
    assert!(
        built.tree.binaries.signatures.is_empty(),
        "a refused signing leaves the tree unsigned"
    );
    assert!(
        built
            .tree
            .envelopes
            .values()
            .all(|e| e.signatures.is_empty())
    );
}

#[test]
fn a_target_file_with_one_byte_changed_is_refused() {
    let (release, c) = (release(), Custodians::new());
    let mut built = build(&release, &c, None).unwrap();
    sign_both_environments(&mut built.tree, &c, &release);
    let targets = TempDir::new();
    stage_target_files(&release, &built.tree, &targets.0);
    let (path, descriptor) = built.tree.binaries.signed.targets.iter().next().unwrap();
    let file = targets
        .0
        .join(grdr_update::mirror::consistent_target_path(path, &descriptor.sha256).unwrap());
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[0] ^= 1;
    std::fs::write(&file, bytes).unwrap();
    let err = check(&built.tree, &c, &release, None, Some(&targets.0)).unwrap_err();
    assert!(
        matches!(
            err,
            ReleaseTufError::Update(UpdateError::ArtifactIntegrity { .. })
        ),
        "{err}"
    );
}

#[test]
fn an_asset_whose_url_the_distribution_does_not_serve_is_refused() {
    let (mut release, c) = (release(), Custodians::new());
    let mut built = build(&release, &c, None).unwrap();
    sign_both_environments(&mut built.tree, &c, &release);
    release.manifest.artefacts[0].uri = "https://elsewhere.example/asset".into();
    let err = check(&built.tree, &c, &release, None, None).unwrap_err();
    assert!(
        err.to_string().contains("no `targets` update source"),
        "{err}"
    );
}

#[test]
fn a_manifest_the_attestation_does_not_cover_or_a_target_without_a_component_is_refused() {
    let (mut release, c) = (release(), Custodians::new());
    release.attestation.bundle_version = "9.9.9".into();
    assert!(matches!(
        build(&release, &c, None).err().unwrap(),
        ReleaseTufError::Refused(_)
    ));
    release.attestation.bundle_version = VERSION.into();
    release.manifest.artefacts[0].component = None;
    assert!(matches!(
        build(&release, &c, None).err().unwrap(),
        ReleaseTufError::Refused(_)
    ));
    release.manifest.artefacts[0].component = Some("../escape".into());
    assert!(matches!(
        build(&release, &c, None).err().unwrap(),
        ReleaseTufError::Refused(_)
    ));
}

#[test]
fn the_files_of_a_tree_are_planned_in_publication_order_and_the_copies_agree() {
    let (release, c) = (release(), Custodians::new());
    let mut built = build(&release, &c, None).unwrap();
    sign_both_environments(&mut built.tree, &c, &release);
    let stages = built.tree.stages().unwrap();
    let order: Vec<PublishStage> = stages.iter().map(|(stage, _)| *stage).collect();
    assert_eq!(
        order,
        [
            PublishStage::Targets,
            PublishStage::Delegated,
            PublishStage::Snapshot,
            PublishStage::Timestamp
        ]
    );
    let timestamp = stages.last().unwrap();
    assert_eq!(timestamp.1, vec![RoleFile::Timestamp.path()]);
    let all: Vec<&String> = stages.iter().flat_map(|(_, paths)| paths).collect();
    assert_eq!(
        all.len(),
        all.iter().collect::<BTreeSet<_>>().len(),
        "no file twice"
    );

    let dir = TempDir::new();
    built.tree.write(&dir.0).unwrap();
    let files = built.tree.files().unwrap();
    let plain = files
        .iter()
        .find(|f| f.path == RoleFile::Binaries.path())
        .unwrap();
    let digest = canonical_sha256(
        &grdr_update::tuf_types::canonical_json(&built.tree.binaries.signed).unwrap(),
    );
    let immutable = files
        .iter()
        .find(|f| f.path == format!("tuf/{digest}.binaries.json"))
        .unwrap();
    assert_eq!(plain.bytes, immutable.bytes);

    let copy = dir.0.join(format!("tuf/{digest}.binaries.json"));
    std::fs::write(&copy, b"{}").unwrap();
    assert!(check_files_on_disk(&dir.0, &built.tree).is_err());
}

#[test]
fn a_stage_is_confirmed_only_when_the_origin_serves_the_published_bytes() {
    let (release, c) = (release(), Custodians::new());
    let mut built = build(&release, &c, None).unwrap();
    sign_both_environments(&mut built.tree, &c, &release);
    let origin_dir = TempDir::new();
    let patience = Patience {
        timeout: Duration::from_millis(0),
        poll: Duration::from_millis(0),
    };
    let origin = MirrorOrigin::open_with_policy(
        origin_dir.0.to_str().unwrap(),
        Duration::from_secs(1),
        MirrorHttpPolicy::default(),
    )
    .unwrap();
    let file = built
        .tree
        .files()
        .unwrap()
        .into_iter()
        .find(|f| f.stage == PublishStage::Timestamp)
        .unwrap();

    let missing =
        wait_until_served("origin", &origin, &file.path, &file.bytes, &patience).unwrap_err();
    assert!(matches!(missing, ReleaseTufError::Origin(_)), "{missing}");

    built.tree.write(&origin_dir.0).unwrap();
    wait_until_served("origin", &origin, &file.path, &file.bytes, &patience).unwrap();

    std::fs::write(origin_dir.0.join(&file.path), b"stale").unwrap();
    assert!(wait_until_served("origin", &origin, &file.path, &file.bytes, &patience).is_err());
}

#[test]
fn a_manifest_that_does_not_say_which_assets_are_targets_is_refused() {
    let dir = TempDir::new();
    let path = dir.0.join("release-manifest.json");
    std::fs::write(
        &path,
        r#"{"bundle_version":"1.0.0","artefacts":[{"name":"a","os":"linux","arch":"x86_64","uri":"u","sha256":"s","size_bytes":1}]}"#,
    )
    .unwrap();
    assert!(read_manifest(&path).is_err());
}

#[test]
fn an_attestation_whose_rebuild_did_not_verify_is_refused() {
    let dir = TempDir::new();
    let path = dir.0.join("attestation.json");
    std::fs::write(
        &path,
        r#"{"bundle_version":"1.0.0","rebuilder_verified":false,"assets":{}}"#,
    )
    .unwrap();
    assert!(read_attestation(&path).is_err());
}

#[test]
fn a_signer_refuses_a_document_the_next_one_up_does_not_commit_to() {
    let (release, c) = (release(), Custodians::new());
    let mut built = build(&release, &c, None).unwrap();
    let approved = approved(&release);
    let dropped = built
        .tree
        .binaries
        .signed
        .targets
        .keys()
        .next()
        .cloned()
        .unwrap();
    built.tree.binaries.signed.targets.remove(&dropped);
    built.tree.envelopes.remove(&dropped);
    for (role, signer) in [
        (SignedRole::Binaries, &c.binaries[0]),
        (SignedRole::Snapshot, &c.snapshot),
    ] {
        let err = sign_with(
            &mut built.tree,
            &c,
            &release,
            signer,
            role,
            Some(&approved),
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("does not commit"),
            "{role:?}: {err}"
        );
    }
    assert!(built.tree.binaries.signatures.is_empty());
}

#[test]
fn a_signer_refuses_a_lifetime_beyond_its_limit_and_a_document_already_expired() {
    let (release, c) = (release(), Custodians::new());
    let mut generous = release_clone(&release);
    generous.limits.timestamp_expires_days = generous.limits.snapshot_expires_days;
    let mut built = build(&generous, &c, None).unwrap();
    let err = sign_with(
        &mut built.tree,
        &c,
        &release,
        &c.timestamp,
        SignedRole::Timestamp,
        None,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, ReleaseTufError::Refused(_)), "{err}");

    let mut built = build(&release, &c, None).unwrap();
    sign_with(
        &mut built.tree,
        &c,
        &release,
        &c.timestamp,
        SignedRole::Timestamp,
        None,
        None,
    )
    .unwrap();
    let root = c.root().signed;
    let later = SignContext {
        root: &root,
        previous: None,
        limits: &release.limits,
        payload_type: &release.dist.signing.binary_manifest_payload_type,
        now: Timestamp::now()
            .checked_add(jiff::SignedDuration::from_secs(10 * 86_400))
            .unwrap(),
    };
    let err = sign_role(
        &mut built.tree,
        &later,
        &c.snapshot,
        SignedRole::Snapshot,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, ReleaseTufError::Refused(_)), "{err}");
}

#[test]
fn a_stage_name_in_the_plan_is_the_name_confirm_accepts() {
    use clap::ValueEnum as _;
    let (release, c) = (release(), Custodians::new());
    let built = build(&release, &c, None).unwrap();
    for (stage, _) in built.tree.stages().unwrap() {
        let listed = serde_json::to_value(stage).unwrap();
        let accepted = stage.to_possible_value().unwrap();
        assert_eq!(listed.as_str(), Some(accepted.get_name()));
    }
}

#[test]
fn sign_and_check_refuse_wrong_roles_non_empty_targets_bad_versions_and_oversized_trees() {
    let (release, c) = (release(), Custodians::new());
    let mut built = build(&release, &c, None).unwrap();
    let approved = approved(&release);

    let mut wrong_role = built.tree.clone();
    wrong_role.targets.signed.role = TufRole::Binaries;
    assert!(
        sign_with(
            &mut wrong_role,
            &c,
            &release,
            &c.targets[0],
            SignedRole::Targets,
            None,
            None
        )
        .is_err()
    );
    assert!(check(&wrong_role, &c, &release, None, None).is_err());

    let mut direct_targets = built.tree.clone();
    let (sample_path, sample_desc) = direct_targets
        .binaries
        .signed
        .targets
        .iter()
        .next()
        .unwrap();
    direct_targets
        .targets
        .signed
        .targets
        .insert(sample_path.clone(), sample_desc.clone());
    assert!(
        sign_with(
            &mut direct_targets,
            &c,
            &release,
            &c.targets[0],
            SignedRole::Targets,
            None,
            None
        )
        .is_err()
    );
    assert!(check(&direct_targets, &c, &release, None, None).is_err());

    let mut zero_version = built.tree.clone();
    zero_version.timestamp.signed.version = 0;
    assert!(
        sign_with(
            &mut zero_version,
            &c,
            &release,
            &c.timestamp,
            SignedRole::Timestamp,
            None,
            None
        )
        .is_err()
    );
    assert!(check(&zero_version, &c, &release, None, None).is_err());

    let mut tight = release_clone(&release);
    tight.limits.binaries_max_bytes = 64;
    assert!(matches!(
        sign_with(
            &mut built.tree,
            &c,
            &tight,
            &c.binaries[0],
            SignedRole::Binaries,
            Some(&approved),
            None
        ),
        Err(ReleaseTufError::Budget { .. })
    ));

    let mut bad_gen = build(&release, &c, None).unwrap().tree;
    for desc in bad_gen.binaries.signed.targets.values_mut() {
        desc.generation = 99;
    }
    assert!(check(&bad_gen, &c, &release, None, None).is_err());
}

#[test]
fn sign_refuses_tampered_or_extra_envelopes_without_mutating_the_tree() {
    let (release, c) = (release(), Custodians::new());
    let approved = approved(&release);

    let mut wrong_type = build(&release, &c, None).unwrap().tree;
    wrong_type
        .envelopes
        .values_mut()
        .next()
        .unwrap()
        .payload_type = "application/vnd.wrong+json".into();
    assert!(
        sign_with(
            &mut wrong_type,
            &c,
            &release,
            &c.binaries[0],
            SignedRole::Binaries,
            Some(&approved),
            None
        )
        .is_err()
    );
    assert!(wrong_type.binaries.signatures.is_empty());

    let mut extra_env = build(&release, &c, None).unwrap().tree;
    let first_env = extra_env.envelopes.values().next().unwrap().clone();
    extra_env.envelopes.insert(
        "binaries/linux/x86_64/extra/1.2.3/extra.bin".into(),
        first_env,
    );
    assert!(
        sign_with(
            &mut extra_env,
            &c,
            &release,
            &c.binaries[0],
            SignedRole::Binaries,
            Some(&approved),
            None
        )
        .is_err()
    );
    assert!(extra_env.binaries.signatures.is_empty());
}

#[test]
fn approvals_bind_asset_name_version_and_previous_versions_and_verify_root() {
    let (mut release, c) = (release(), Custodians::new());
    let mut built = build(&release, &c, None).unwrap();

    // Swapping two approved digests under each other's asset names is refused.
    let mut swapped = approved(&release);
    let keys: Vec<String> = release.attestation.assets.keys().cloned().collect();
    let d0 = swapped.assets[&keys[0]].clone();
    let d1 = swapped.assets[&keys[1]].clone();
    swapped.assets.insert(keys[0].clone(), d1);
    swapped.assets.insert(keys[1].clone(), d0);
    assert!(
        sign_with(
            &mut built.tree,
            &c,
            &release,
            &c.binaries[0],
            SignedRole::Binaries,
            Some(&swapped),
            None
        )
        .is_err()
    );

    // Mismatched bundle_version is refused in both sign_role and check_tree.
    let mut wrong_ver = approved(&release);
    wrong_ver.bundle_version = Some("9.9.9".into());
    assert!(
        sign_with(
            &mut built.tree,
            &c,
            &release,
            &c.binaries[0],
            SignedRole::Binaries,
            Some(&wrong_ver),
            None
        )
        .is_err()
    );
    let valid_approved = approved(&release);
    let published = PublishedVersions {
        timestamp: 1,
        snapshot: 1,
        targets: 1,
        binaries: 1,
    };
    assert!(matches!(
        sign_with(
            &mut built.tree,
            &c,
            &release,
            &c.binaries[0],
            SignedRole::Binaries,
            Some(&valid_approved),
            Some(published)
        ),
        Err(ReleaseTufError::VersionNotHigher { published: 1, .. })
    ));

    sign_both_environments(&mut built.tree, &c, &release);
    release.attestation.bundle_version = "9.9.9".into();
    assert!(check(&built.tree, &c, &release, None, None).is_err());

    // Digest-only lines are rejected by read_digest_list.
    let dir = TempDir::new();
    let digests_file = dir.0.join("digests.txt");
    std::fs::write(&digests_file, format!("{}\n", "a".repeat(64))).unwrap();
    assert!(read_digest_list(&digests_file).is_err());

    // Deployment root and tampered project root are rejected by read_project_root.
    let mut dep_root = c.root();
    dep_root.signed.root_kind = TufRootKind::Deployment;
    let dep_path = dir.0.join("dep.root.json");
    std::fs::write(&dep_path, serde_json::to_vec(&dep_root).unwrap()).unwrap();
    assert!(read_project_root(&dep_path, Timestamp::now()).is_err());

    let mut bad_sig_root = c.root();
    bad_sig_root.signatures.pop();
    let bad_path = dir.0.join("bad.root.json");
    std::fs::write(&bad_path, serde_json::to_vec(&bad_sig_root).unwrap()).unwrap();
    assert!(read_project_root(&bad_path, Timestamp::now()).is_err());
}

#[test]
fn published_versions_rejects_partial_trees_and_build_rejects_zero_or_duplicate_targets() {
    let (mut release, c) = (release(), Custodians::new());
    let built = build(&release, &c, None).unwrap();
    let dir = TempDir::new();
    built.tree.write(&dir.0).unwrap();
    std::fs::remove_file(dir.0.join(RoleFile::Binaries.path())).unwrap();
    assert!(PublishedVersions::read(&dir.0).is_err());

    let mut dup = release_clone(&release);
    let first = dup.manifest.artefacts[0].clone();
    dup.manifest.artefacts.push(first);
    assert!(build(&dup, &c, None).is_err());

    release.manifest.artefacts[0].size_bytes = 0;
    assert!(build(&release, &c, None).is_err());

    let bad_manifest = dir.0.join("bad-manifest.json");
    std::fs::write(
        &bad_manifest,
        format!(
            r#"{{"bundle_version":"1.0.0","artefacts":[{{"name":"CON","os":"linux","arch":"x86_64","uri":"u","sha256":"{}","size_bytes":1,"binaries_target":true,"component":"c"}}]}}"#,
            "a".repeat(64)
        ),
    )
    .unwrap();
    assert!(read_manifest(&bad_manifest).is_err());
}

#[test]
fn confirm_requires_https_for_remote_origins_and_classifies_transient_errors() {
    assert!(open_origin("http://mirror.example", Duration::from_secs(1)).is_err());
    assert!(open_origin("ftp://mirror.example", Duration::from_secs(1)).is_err());
    assert!(is_transient_origin_error(&AirgapCliError::Io {
        path: "https://mirror.example/tuf/timestamp.json".into(),
        detail: "unexpected HTTP status 503 Service Unavailable".into(),
        denied: false,
    }));
    assert!(is_transient_origin_error(&AirgapCliError::Io {
        path: "https://mirror.example/tuf/timestamp.json".into(),
        detail: "DNS resolution failed for `mirror.example`: temporary failure".into(),
        denied: false,
    }));
    assert!(!is_transient_origin_error(&AirgapCliError::Io {
        path: "https://mirror.example/tuf/timestamp.json".into(),
        detail: "unexpected HTTP status 403 Forbidden".into(),
        denied: false,
    }));
    assert!(!is_transient_origin_error(&AirgapCliError::InvalidInput(
        "SSRF guard".into()
    )));
}
