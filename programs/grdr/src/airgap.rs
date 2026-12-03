// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Air-gap CLI commands (`grdr airgap build|verify`) and offline S-31 TUF/DSSE verification.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Subcommand;
use grdr_update::{
    AirgapVerificationOutcome, BundleApprovalState, RolloutHaltEntry, UpdateError, UpdateTrust,
    verify_airgap_bundle,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::airgap_bundle::{
    AirgapBuildRequest, PATH_MANIFEST_JSON, build_airgap_tar, root_fingerprint,
};
use crate::airgap_verify::{
    extract_verified_artifacts, load_parsed_tar_bundle, read_root_metadata_file,
    resolve_trust_anchor, verify_required_bundle_envelope,
};

#[derive(Debug, Subcommand)]
pub enum AirgapCommand {
    /// Package signed content packs into an offline OCI-layout / POSIX tar air-gap bundle.
    Build {
        #[arg(long, default_value = "packs")]
        packs_dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "grdr-airgap-bundle")]
        bundle_id: String,
        #[arg(long, default_value = "0.1.0")]
        version: String,
        #[arg(long, default_value_t = 365)]
        expires_days: i64,
        #[arg(long = "halt")]
        halts: Vec<String>,
        #[arg(long)]
        key_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        ephemeral_dev_keys: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Verify an air-gap bundle offline against project TUF/DSSE roots before extraction.
    Verify {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        root: Option<PathBuf>,
        #[arg(long)]
        expected_fingerprint: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        print_root: bool,
        #[arg(long)]
        accept_terms: Option<String>,
        #[arg(long, default_value = "local-operator")]
        operator_id: String,
        #[arg(long = "halt")]
        halts: Vec<String>,
        #[arg(long)]
        extract: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgapRootReport {
    pub verified: bool,
    pub root_fingerprint: String,
    pub root_version: u64,
    pub root_expires: Timestamp,
    pub manifest_sha256: String,
    pub key_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AirgapCliError {
    #[error("GRDR-AIRGAP-0001: I/O failure on `{path}`: {detail}")]
    Io { path: String, detail: String },
    #[error("GRDR-AIRGAP-0002: {0}")]
    InvalidInput(String),
    #[error("GRDR-AIRGAP-0005: pack {pack:?}, file {file:?}: {detail}")]
    PackInput {
        pack: String,
        file: String,
        detail: String,
    },
    #[error("{0}")]
    Update(#[from] UpdateError),
}

pub fn handle_airgap_command(cmd: AirgapCommand) -> ExitCode {
    match run_airgap(cmd) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

fn run_airgap(cmd: AirgapCommand) -> Result<ExitCode, AirgapCliError> {
    match cmd {
        AirgapCommand::Build {
            packs_dir,
            out,
            bundle_id,
            version,
            expires_days,
            halts,
            key_dir,
            ephemeral_dev_keys,
            json,
        } => {
            let halted = parse_halts(&halts)?;
            let summary = build_airgap_tar(&AirgapBuildRequest {
                packs_dir: &packs_dir,
                out: &out,
                bundle_id: &bundle_id,
                version: &version,
                expires_days,
                halted_releases: &halted,
                key_dir: key_dir.as_deref(),
                allow_ephemeral_dev_keys: ephemeral_dev_keys,
            })?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary)
                        .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?
                );
            } else {
                println!(
                    "Built {}@{} ({} entries) -> {} (root_fp={} manifest_sha256={})",
                    summary.bundle_id,
                    summary.bundle_version,
                    summary.entries_count,
                    summary.out,
                    summary.root_fingerprint,
                    summary.manifest_sha256
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        AirgapCommand::Verify {
            bundle,
            root,
            expected_fingerprint,
            state_dir,
            print_root,
            accept_terms,
            operator_id,
            halts,
            extract,
            json,
        } => {
            if print_root {
                let report = inspect_bundle_root(&bundle, root.as_deref())?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report)
                            .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?
                    );
                } else {
                    println!(
                        "Project root_fp={} version={} expires={} manifest_sha256={} (unverified; confirm out-of-band)",
                        report.root_fingerprint,
                        report.root_version,
                        report.root_expires,
                        report.manifest_sha256
                    );
                }
                return Ok(ExitCode::SUCCESS);
            }
            let halted = parse_halts(&halts)?;
            let res = verify_airgap_tar_file(
                &bundle,
                root.as_deref(),
                expected_fingerprint.as_deref(),
                state_dir.as_deref(),
                accept_terms.as_deref(),
                &operator_id,
                &halted,
                extract.as_deref(),
            );
            print_verify_result(res, json)
        }
    }
}

pub fn inspect_bundle_root(
    bundle_path: &Path,
    override_root: Option<&Path>,
) -> Result<AirgapRootReport, AirgapCliError> {
    let parsed = load_parsed_tar_bundle(bundle_path)?;
    let root = match override_root {
        Some(p) => read_root_metadata_file(p)?,
        None => parsed.embedded_root.ok_or_else(|| {
            UpdateError::MalformedMetadata("missing meta/project-root.json".into())
        })?,
    };
    Ok(AirgapRootReport {
        verified: false,
        root_fingerprint: root_fingerprint(&root.signed)?,
        root_version: root.signed.version,
        root_expires: root.signed.expires,
        manifest_sha256: parsed.manifest_sha256,
        key_ids: root.signed.keys.keys().cloned().collect(),
    })
}

#[allow(clippy::too_many_arguments)]
pub fn verify_airgap_tar_file(
    bundle_path: &Path,
    override_root: Option<&Path>,
    expected_fingerprint: Option<&str>,
    state_dir: Option<&Path>,
    accept_terms_digest: Option<&str>,
    operator_id: &str,
    external_halts: &[RolloutHaltEntry],
    extract_dir: Option<&Path>,
) -> Result<(AirgapVerificationOutcome, String), AirgapCliError> {
    let parsed = load_parsed_tar_bundle(bundle_path)?;
    let trusted_root =
        resolve_trust_anchor(override_root, state_dir, expected_fingerprint, &parsed)?;
    let actual_root_fp = root_fingerprint(&trusted_root.signed)?;
    if let Some(expected_fp) = expected_fingerprint
        && actual_root_fp != expected_fp
    {
        return Err(UpdateError::UnauthorizedRoot(format!(
            "project root fingerprint `{actual_root_fp}` != expected `{expected_fp}`"
        ))
        .into());
    }

    let now = Timestamp::now();
    let trust = UpdateTrust::new(trusted_root, now)?;
    let approval = match accept_terms_digest {
        None => BundleApprovalState::AwaitingTermsAcceptance,
        Some(accepted) if accepted != parsed.manifest_sha256 => {
            return Err(AirgapCliError::InvalidInput(format!(
                "GRDR-UPD-0010: --accept-terms digest `{accepted}` != bundle manifest `{}`",
                parsed.manifest_sha256
            )));
        }
        Some(_) => BundleApprovalState::TermsAccepted {
            operator_id: operator_id.to_owned(),
            accepted_at: now,
        },
    };

    let dsse_payload = parsed.envelope.decode_payload()?;
    if dsse_payload != parsed.manifest_bytes {
        return Err(UpdateError::ArtifactIntegrity {
            target: PATH_MANIFEST_JSON.into(),
            detail: "meta/airgap-manifest.json diverges from DSSE payload".into(),
        }
        .into());
    }

    let outcome = verify_airgap_bundle(
        &trust,
        &parsed.envelope,
        &parsed.artifacts,
        &approval,
        external_halts,
        now,
    )?;

    verify_required_bundle_envelope(&parsed, &outcome, &actual_root_fp)?;

    if let Some(dest) = extract_dir {
        extract_verified_artifacts(dest, &parsed.artifacts)?;
    }
    Ok((outcome, parsed.manifest_sha256))
}

fn print_verify_result(
    res: Result<(AirgapVerificationOutcome, String), AirgapCliError>,
    json: bool,
) -> Result<ExitCode, AirgapCliError> {
    match res {
        Ok((verified, manifest_sha)) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "apiVersion": "grdr.cli.v1alpha1",
                        "type": "airgap.verify",
                        "verified": true,
                        "manifest_sha256": manifest_sha,
                        "outcome": verified,
                    })
                );
            } else {
                println!(
                    "Verified air-gap bundle {}@{} ({} entries, operator={})",
                    verified.bundle_id,
                    verified.bundle_version,
                    verified.verified_entries,
                    verified.operator_id
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "apiVersion": "grdr.cli.v1alpha1",
                        "type": "airgap.verify",
                        "verified": false,
                        "error": err.to_string(),
                    })
                );
            } else {
                eprintln!("{err}");
            }
            Ok(ExitCode::FAILURE)
        }
    }
}

fn parse_halts(raw: &[String]) -> Result<Vec<RolloutHaltEntry>, AirgapCliError> {
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let Some((pack_and_ver, reason)) = item.split_once(':') else {
            return Err(AirgapCliError::InvalidInput(format!(
                "halt `{item}` must be `<pack>@<ver>:<reason>`"
            )));
        };
        let Some((pack_id, version)) = pack_and_ver.split_once('@') else {
            return Err(AirgapCliError::InvalidInput(format!(
                "halt `{item}` missing `@<ver>`"
            )));
        };
        out.push(RolloutHaltEntry {
            pack_id: pack_id.to_owned(),
            version: version.to_owned(),
            reason: reason.to_owned(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_core::detect::pack_sig::verify_project_pack_signature_json;
    use grdr_update::AirgapBundleManifest;
    use std::collections::BTreeMap;
    use std::fs;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("grdr-airgap-cli-{}", uuid::Uuid::now_v7().simple()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn shipped_packs() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .unwrap()
            .join("packs")
    }

    fn build_test_bundle(
        packs_dir: &Path,
        base: &Path,
    ) -> Result<crate::airgap_bundle::AirgapBuildSummary, AirgapCliError> {
        build_airgap_tar(&AirgapBuildRequest {
            packs_dir,
            out: &base.join("grdr-airgap.tar"),
            bundle_id: "test-airgap",
            version: "2.0.0",
            expires_days: 90,
            halted_releases: &[],
            key_dir: Some(&base.join("keys")),
            allow_ephemeral_dev_keys: false,
        })
    }

    #[test]
    fn builds_exact_shipped_pack_contents_and_verifies_after_terms_acceptance() {
        let base = TestDir::new();
        let packs_dir = shipped_packs();
        let tar_path = base.0.join("grdr-airgap.tar");
        let summary = build_test_bundle(&packs_dir, &base.0).unwrap();

        let mut expected = BTreeMap::new();
        for dir in fs::read_dir(packs_dir).unwrap() {
            let dir = dir.unwrap();
            let signature = dir.path().join("signature.json");
            if !signature.is_file() {
                continue;
            }
            let verified =
                verify_project_pack_signature_json(&fs::read_to_string(signature).unwrap())
                    .unwrap();
            let name = dir.file_name();
            for (file, (sha256, length)) in verified.verified_file_sha256s {
                expected.insert(
                    format!("packs/{}/{file}", name.to_str().unwrap()),
                    (
                        verified.pack_id.clone(),
                        verified.version.clone(),
                        sha256,
                        length,
                    ),
                );
            }
        }
        assert!(!expected.is_empty());
        let parsed = load_parsed_tar_bundle(&tar_path).unwrap();
        let manifest: AirgapBundleManifest =
            serde_json::from_slice(&parsed.manifest_bytes).unwrap();
        let actual: BTreeMap<_, _> = manifest
            .entries
            .iter()
            .filter(|entry| entry.path.starts_with("packs/"))
            .map(|entry| {
                (
                    entry.path.clone(),
                    (
                        entry.pack_id.clone(),
                        entry.version.clone(),
                        entry.sha256.clone(),
                        entry.length,
                    ),
                )
            })
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(summary.entries_count, expected.len() + 3);
        assert_eq!(manifest.entries.len(), summary.entries_count);

        let no_anchor = verify_airgap_tar_file(
            &tar_path,
            None,
            None,
            None,
            Some(&summary.manifest_sha256),
            "op-1",
            &[],
            None,
        );
        assert!(matches!(
            no_anchor,
            Err(AirgapCliError::Update(UpdateError::UnauthorizedRoot(_)))
        ));

        let no_terms = verify_airgap_tar_file(
            &tar_path,
            None,
            Some(&summary.root_fingerprint),
            None,
            None,
            "op-1",
            &[],
            None,
        );
        assert!(matches!(
            no_terms,
            Err(AirgapCliError::Update(UpdateError::TermsNotAccepted))
        ));

        let wrong_fp = verify_airgap_tar_file(
            &tar_path,
            None,
            Some("fp_wrong"),
            None,
            Some(&summary.manifest_sha256),
            "op-1",
            &[],
            None,
        );
        assert!(matches!(
            wrong_fp,
            Err(AirgapCliError::Update(UpdateError::UnauthorizedRoot(_)))
        ));

        let extract_dir = base.0.join("out-packs");
        let (ok, _) = verify_airgap_tar_file(
            &tar_path,
            None,
            Some(&summary.root_fingerprint),
            None,
            Some(&summary.manifest_sha256),
            "op-1",
            &[],
            Some(&extract_dir),
        )
        .unwrap();
        assert_eq!(ok.verified_entries, summary.entries_count);
        assert!(extract_dir.join("packs/essentials/pack.toml").is_file());
    }

    fn copy_detections(base: &Path) -> PathBuf {
        let src = shipped_packs().join("detections");
        let packs = base.join("packs");
        let dest = packs.join("detections");
        fs::create_dir_all(&dest).unwrap();
        let signature_path = src.join("signature.json");
        let signature = fs::read_to_string(&signature_path).unwrap();
        let manifest = verify_project_pack_signature_json(&signature).unwrap();
        fs::copy(signature_path, dest.join("signature.json")).unwrap();
        for rel in manifest.verified_file_sha256s.keys() {
            let target = dest.join(rel);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::copy(src.join(rel), target).unwrap();
        }
        packs
    }

    fn assert_pack_refused(
        base: &Path,
        packs: &Path,
        pack_name: &str,
        file_name: &str,
        detail: &str,
    ) {
        let err = build_test_bundle(packs, base).unwrap_err();
        assert!(
            matches!(&err, AirgapCliError::PackInput { pack, file, detail: reason }
            if pack == pack_name && file == file_name && reason.contains(detail)),
            "{err}"
        );
        assert!(err.to_string().starts_with("GRDR-AIRGAP-0005:"));
        assert!(!base.join("grdr-airgap.tar").exists());
        assert!(!base.join("keys").exists());
    }

    #[test]
    fn refuses_an_unlisted_rule() {
        let base = TestDir::new();
        let packs = copy_detections(&base.0);
        fs::copy(
            shipped_packs().join("airgap-source-only.txt"),
            packs.join("airgap-source-only.txt"),
        )
        .unwrap();
        fs::write(
            packs.join("detections/rules/local.yaml"),
            b"title: Local rule\n",
        )
        .unwrap();
        assert_pack_refused(
            &base.0,
            &packs,
            "detections",
            "rules/local.yaml",
            "absent from the signed manifest",
        );
    }

    #[test]
    fn refuses_a_file_edited_after_signing() {
        let base = TestDir::new();
        let packs = copy_detections(&base.0);
        let path = packs.join("detections/response-actions.yaml");
        let mut bytes = fs::read(&path).unwrap();
        *bytes.first_mut().unwrap() ^= 1;
        fs::write(path, bytes).unwrap();
        assert_pack_refused(
            &base.0,
            &packs,
            "detections",
            "response-actions.yaml",
            "SHA-256 mismatch",
        );
    }

    #[test]
    fn refuses_a_missing_signed_file() {
        let base = TestDir::new();
        let packs = copy_detections(&base.0);
        fs::remove_file(packs.join("detections/response-actions.yaml")).unwrap();
        assert_pack_refused(
            &base.0,
            &packs,
            "detections",
            "response-actions.yaml",
            "signed file is missing",
        );
    }

    #[test]
    fn refuses_a_pack_with_an_invalid_signature() {
        let base = TestDir::new();
        let packs = copy_detections(&base.0);
        let path = packs.join("detections/signature.json");
        let mut doc: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let mut signature = doc["signature_b64"].as_str().unwrap().to_owned();
        let replacement = if signature.starts_with('A') { "B" } else { "A" };
        signature.replace_range(..1, replacement);
        doc["signature_b64"] = signature.into();
        fs::write(path, serde_json::to_vec(&doc).unwrap()).unwrap();
        assert_pack_refused(&base.0, &packs, "detections", "signature.json", "signature");
    }

    #[test]
    fn refuses_a_file_outside_any_signed_pack() {
        let base = TestDir::new();
        let packs = copy_detections(&base.0);
        fs::write(packs.join("local.yaml"), b"title: Local rule\n").unwrap();
        assert_pack_refused(
            &base.0,
            &packs,
            "packs",
            "local.yaml",
            "outside any signed pack",
        );
    }

    #[test]
    fn refuses_an_unsigned_pack_directory() {
        let base = TestDir::new();
        let packs = copy_detections(&base.0);
        fs::create_dir(packs.join("base")).unwrap();
        fs::write(packs.join("base/pack.toml"), b"id = \"local\"\n").unwrap();
        assert_pack_refused(&base.0, &packs, "base", "signature.json", "signature.json");
    }
}
