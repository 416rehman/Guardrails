// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Subprocess test of `grdr release tuf`: a release is built, signed by the two custodian
//! environments in turn with keys on standard input, checked, and then imported by
//! `grdr update import` as a site would import it.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use grdr_crypto::SigningKeypair;
use grdr_model::SigningKeypairExt as _;
use grdr_ports::dist::{DistSourceRole, load_embedded_dist_manifest};
use grdr_ports::dist_target::TargetFile;
use grdr_update::tuf_types::canonical_json;
use grdr_update::{
    RootKeyRole, RootMetadata, SignedMetadata, TufRole, TufRootKind, canonical_sha256,
    sign_metadata,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

const VERSION: &str = "1.2.3";
const ARCHIVE: &str = "grdr-1.2.3-x86_64-unknown-linux-musl-user.tar.zst";
const UNREPRODUCED: &str = "grdr-1.2.3-x86_64-pc-windows-msvc-user.zip";

struct Dir(PathBuf);

impl Dir {
    fn new() -> Result<Self, Box<dyn Error>> {
        let dir =
            std::env::temp_dir().join(format!("grdr-release-tuf-cli-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Keys {
    root: [SigningKeypair; 2],
    targets: [SigningKeypair; 2],
    binaries: [SigningKeypair; 2],
    snapshot: SigningKeypair,
    timestamp: SigningKeypair,
}

fn key() -> Result<SigningKeypair, Box<dyn Error>> {
    Ok(SigningKeypair::generate()?)
}

impl Keys {
    fn new() -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            root: [key()?, key()?],
            targets: [key()?, key()?],
            binaries: [key()?, key()?],
            snapshot: key()?,
            timestamp: key()?,
        })
    }

    fn signed_root(&self) -> Result<SignedMetadata<RootMetadata>, Box<dyn Error>> {
        let roles = [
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
        let mut definitions = BTreeMap::new();
        for (role, signers) in roles {
            for signer in &signers {
                keys.insert(signer.key_id().to_owned(), signer.public_info());
            }
            definitions.insert(
                role,
                RootKeyRole {
                    key_ids: signers.iter().map(|s| s.key_id().to_owned()).collect(),
                    threshold: u32::try_from(signers.len())?,
                },
            );
        }
        let root = RootMetadata {
            root_kind: TufRootKind::Project,
            version: 1,
            expires: "2099-01-01T00:00:00Z".parse()?,
            keys,
            roles: definitions,
            consistent_snapshot: None,
        };
        Ok(sign_metadata(root, &[&self.root[0], &self.root[1]])?)
    }
}

struct Release {
    dir: Dir,
    keys: Keys,
    seeds: Vec<String>,
}

fn grdr(args: &[&str], stdin: Option<&str>) -> Result<Output, Box<dyn Error>> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_grdr"));
    command
        .args(args)
        .env("GRDR_TEST_CALLER", "person")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn()?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(text.as_bytes())?;
    }
    Ok(child.wait_with_output()?)
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn ok(output: Output) -> Result<String, Box<dyn Error>> {
    if output.status.success() {
        return Ok(text(&output));
    }
    Err(format!("exit {:?}: {}", output.status.code(), text(&output)).into())
}

fn p(path: &Path) -> Result<&str, Box<dyn Error>> {
    path.to_str().ok_or_else(|| "non-UTF-8 test path".into())
}

impl Release {
    fn new() -> Result<Self, Box<dyn Error>> {
        let dir = Dir::new()?;
        let keys = Keys::new()?;
        let seeds = [
            &keys.root[0],
            &keys.root[1],
            &keys.targets[0],
            &keys.targets[1],
            &keys.binaries[0],
            &keys.binaries[1],
            &keys.snapshot,
            &keys.timestamp,
        ]
        .iter()
        .map(|k| k.seed_b64())
        .collect();
        fs::create_dir_all(dir.join("assets"))?;
        fs::write(
            dir.join("root.json"),
            serde_json::to_vec(&keys.signed_root()?)?,
        )?;
        let dist = load_embedded_dist_manifest()?;
        let namespace = grdr_schema::brand::embedded()?.identity.namespace.clone();
        let source = dist
            .updates
            .sources
            .iter()
            .find(|s| s.role == DistSourceRole::Targets)
            .ok_or("the distribution has no targets source")?;
        let mut artefacts = Vec::new();
        let mut reproduced = serde_json::Map::new();
        for (name, os, arch, reproduced_by_rebuilder) in [
            (ARCHIVE, "linux", "x86_64", true),
            (UNREPRODUCED, "windows", "x86_64", false),
        ] {
            let bytes = format!("bytes of {name}").into_bytes();
            let sha256 = canonical_sha256(&bytes);
            fs::write(dir.join(&format!("assets/{name}")), &bytes)?;
            let uri = source
                .target_url(&TargetFile {
                    namespace: &namespace,
                    version: VERSION,
                    os,
                    arch,
                    component: "grdr-endpoint",
                    sha256: &sha256,
                    file: name,
                })?
                .ok_or("the targets source has no template")?;
            if reproduced_by_rebuilder {
                reproduced.insert(name.to_owned(), Value::String(sha256.clone()));
            }
            artefacts.push(json!({
                "name": name, "kind": "user-archive", "os": os, "arch": arch, "uri": uri,
                "sha256": sha256, "size_bytes": bytes.len(), "platform_signature_present": false,
                "binaries_target": true, "component": "grdr-endpoint",
            }));
        }
        fs::write(
            dir.join("release-manifest.json"),
            serde_json::to_vec(&json!({ "bundle_version": VERSION, "artefacts": artefacts }))?,
        )?;
        fs::write(
            dir.join("attestation.json"),
            serde_json::to_vec(&json!({
                "bundle_version": VERSION, "rebuilder_verified": true, "assets": reproduced,
            }))?,
        )?;
        Ok(Self { dir, keys, seeds })
    }

    fn path(&self, rel: &str) -> Result<String, Box<dyn Error>> {
        Ok(p(&self.dir.join(rel))?.to_owned())
    }

    fn build(&self, out: &str) -> Result<String, Box<dyn Error>> {
        ok(grdr(
            &[
                "release",
                "tuf",
                "build",
                "--manifest",
                &self.path("release-manifest.json")?,
                "--reproduced",
                &self.path("attestation.json")?,
                "--root",
                &self.path("root.json")?,
                "--assets-dir",
                &self.path("assets")?,
                "--out",
                &self.path(out)?,
            ],
            None,
        )?)
    }

    fn sign(
        &self,
        tree: &str,
        role: &str,
        key: &SigningKeypair,
        extra: &[&str],
    ) -> Result<Output, Box<dyn Error>> {
        let root = self.path("root.json")?;
        let tree = self.path(tree)?;
        let mut args = vec![
            "release", "tuf", "sign", "--tree", &tree, "--root", &root, "--role", role,
        ];
        args.extend_from_slice(extra);
        grdr(&args, Some(&key.seed_b64()))
    }

    /// Both environments' jobs, in the order they run.
    fn sign_everything(&self, tree: &str) -> TestResult {
        let digests = self.path("verified-digests.txt")?;
        let listing = ok(grdr(
            &["release", "tuf", "targets", "--tree", &self.path(tree)?],
            None,
        )?)?;
        fs::write(&digests, &listing)?;
        let attestation = self.path("attestation.json")?;
        let k = &self.keys;
        ok(self.sign(
            tree,
            "binaries",
            &k.binaries[0],
            &["--verified-digests", &digests, "--bundle-version", VERSION],
        )?)?;
        ok(self.sign(tree, "targets", &k.targets[0], &[])?)?;
        ok(self.sign(tree, "snapshot", &k.snapshot, &[])?)?;
        ok(self.sign(tree, "timestamp", &k.timestamp, &[])?)?;
        ok(self.sign(
            tree,
            "binaries",
            &k.binaries[1],
            &["--reproduced", &attestation, "--bundle-version", VERSION],
        )?)?;
        ok(self.sign(tree, "targets", &k.targets[1], &[])?)?;
        Ok(())
    }

    fn check(&self, tree: &str) -> Result<Output, Box<dyn Error>> {
        let targets = self.path(&format!("{tree}/targets"))?;
        grdr(
            &[
                "release",
                "tuf",
                "check",
                "--tree",
                &self.path(tree)?,
                "--root",
                &self.path("root.json")?,
                "--manifest",
                &self.path("release-manifest.json")?,
                "--reproduced",
                &self.path("attestation.json")?,
                "--targets-dir",
                &targets,
            ],
            None,
        )
    }

    fn import(&self, tree: &str, site: &str) -> Result<Output, Box<dyn Error>> {
        let root: SignedMetadata<RootMetadata> =
            serde_json::from_slice(&fs::read(self.dir.join("root.json"))?)?;
        let fingerprint = format!("fp_{}", canonical_sha256(&canonical_json(&root.signed)?));
        for sub in ["state", "blobs", "mirror"] {
            fs::create_dir_all(self.dir.join(&format!("{site}/{sub}")))?;
        }
        grdr(
            &[
                "update",
                "import",
                &self.path(tree)?,
                "--root",
                &self.path("root.json")?,
                "--expected-fingerprint",
                &fingerprint,
                "--state-dir",
                &self.path(&format!("{site}/state"))?,
                "--blob-store-dir",
                &self.path(&format!("{site}/blobs"))?,
                "--mirror-dir",
                &self.path(&format!("{site}/mirror"))?,
            ],
            None,
        )
    }
}

fn contains(haystack: &str, needle: &str) -> TestResult {
    if haystack.contains(needle) {
        return Ok(());
    }
    Err(format!("`{needle}` is missing from: {haystack}").into())
}

fn refused_with(output: &Output, code: &str) -> TestResult {
    let message = text(output);
    if output.status.success() {
        return Err(format!("expected a refusal with {code}, got success: {message}").into());
    }
    contains(&message, code)
}

#[test]
fn a_release_signed_by_both_environments_is_checked_and_imported_by_a_site() -> TestResult {
    let release = Release::new()?;
    let built = release.build("tree")?;
    contains(&built, "1 target(s)")?;
    contains(&built, UNREPRODUCED)?;
    contains(&built, "Not self-updatable this release")?;
    release.sign_everything("tree")?;

    contains(
        &ok(release.check("tree")?)?,
        "the chain verifies under the pinned root",
    )?;
    let plan: Value = serde_json::from_str(&ok(grdr(
        &["release", "tuf", "plan", "--tree", &release.path("tree")?],
        None,
    )?)?)?;
    let stages: Vec<&str> = plan
        .as_array()
        .ok_or("the plan is a list")?
        .iter()
        .filter_map(|stage| stage["stage"].as_str())
        .collect();
    if stages != ["targets", "delegated", "snapshot", "timestamp"] {
        return Err(format!("stages out of order: {stages:?}").into());
    }

    let imported = ok(release.import("tree", "site")?)?;
    contains(&imported, "Mirror import: synced=1")?;
    contains(&imported, "converged=true")
}

#[test]
fn a_changed_archive_a_missing_rebuilder_signature_or_a_wrong_key_is_refused() -> TestResult {
    let release = Release::new()?;
    release.build("tree")?;
    release.sign_everything("tree")?;
    let staged = format!("tree/targets/binaries/linux/x86_64/grdr-endpoint/{VERSION}");
    let archive = fs::read_dir(release.dir.join(&staged))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.to_string_lossy().ends_with(ARCHIVE))
        .ok_or("the staged archive is missing")?;
    let original = fs::read(&archive)?;

    let mut flipped = original.clone();
    if let Some(byte) = flipped.first_mut() {
        *byte ^= 1;
    }
    fs::write(&archive, &flipped)?;
    refused_with(&release.check("tree")?, "GRDR-UPD-0007")?;
    refused_with(&release.import("tree", "site-flipped")?, "GRDR-UPD-0007")?;
    fs::write(&archive, &original)?;

    let binaries_path = release.dir.join("tree/tuf/binaries.json");
    let mut binaries: Value = serde_json::from_slice(&fs::read(&binaries_path)?)?;
    binaries["signatures"]
        .as_array_mut()
        .ok_or("signatures is a list")?
        .pop();
    fs::write(&binaries_path, serde_json::to_vec(&binaries)?)?;
    refused_with(
        &release.import("tree", "site-one-signature")?,
        "GRDR-UPD-0002",
    )?;

    let wrong = release.sign("tree", "snapshot", &release.keys.targets[0], &[])?;
    refused_with(&wrong, "GRDR-RELEASE-0003")?;
    let message = text(&wrong);
    match release
        .seeds
        .iter()
        .find(|seed| message.contains(seed.as_str()))
    {
        Some(_) => Err("a key value was printed".into()),
        None => Ok(()),
    }
}

#[test]
fn a_signer_refuses_targets_it_did_not_verify_and_a_tree_below_the_published_version() -> TestResult
{
    let release = Release::new()?;
    release.build("tree")?;
    let empty = release.path("none.txt")?;
    fs::write(&empty, "")?;
    let refused = release.sign(
        "tree",
        "binaries",
        &release.keys.binaries[0],
        &["--verified-digests", &empty],
    )?;
    refused_with(&refused, "GRDR-RELEASE-0003")?;

    release.sign_everything("tree")?;
    let tree_path = release.path("tree")?;
    let stale_sign = release.sign(
        "tree",
        "snapshot",
        &release.keys.snapshot,
        &["--previous", &tree_path],
    )?;
    refused_with(&stale_sign, "GRDR-RELEASE-0005")?;

    let stale = grdr(
        &[
            "release",
            "tuf",
            "check",
            "--tree",
            &tree_path,
            "--root",
            &release.path("root.json")?,
            "--previous",
            &tree_path,
        ],
        None,
    )?;
    refused_with(&stale, "GRDR-RELEASE-0005")
}
