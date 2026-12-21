// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Subprocess CLI integration tests for S-31 air-gap, egress, support-bundle, comply, and enrolment commands.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use grdr_core::audit::{GENESIS_PREV_HASH, compute_chain_hash};

fn grdr_bin() -> &'static str {
    env!("CARGO_BIN_EXE_grdr")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map_or_else(
            || PathBuf::from(env!("CARGO_MANIFEST_DIR")),
            Path::to_path_buf,
        )
}

fn cli_command(workdir: &Path) -> Command {
    let mut command = Command::new(grdr_bin());
    command
        .current_dir(workdir)
        .env("HOME", workdir)
        .env("USERPROFILE", workdir)
        .env("GRDR_TEST_CALLER", "person");
    command
}

fn run_cli(args: &[&str], workdir: &Path) -> Result<Output, Box<dyn Error>> {
    Ok(cli_command(workdir).args(args).output()?)
}

fn p_str(path: &Path) -> Result<&str, Box<dyn Error>> {
    path.to_str().ok_or_else(|| "non-UTF-8 test path".into())
}

fn check(cond: bool, msg: &str) -> Result<(), Box<dyn Error>> {
    if !cond {
        return Err(msg.into());
    }
    Ok(())
}

fn write_valid_chain_log(path: &Path, receipt_id: &str) -> Result<(), Box<dyn Error>> {
    let payload = format!(
        "{{\"event\":\"decision\",\"prev_hash\":\"{GENESIS_PREV_HASH}\",\"receipt_id\":\"{receipt_id}\",\"seq\":0}}"
    );
    let h0 = compute_chain_hash(GENESIS_PREV_HASH, payload.as_bytes());
    let line = format!(
        "{{\"event\":\"decision\",\"receipt_id\":\"{receipt_id}\",\"seq\":0,\"prev_hash\":\"{GENESIS_PREV_HASH}\",\"entry_hash\":\"{h0}\"}}\n"
    );
    fs::write(path, line)?;
    Ok(())
}

fn verify_egress_cli_flow() -> Result<(), Box<dyn Error>> {
    let dir =
        std::env::temp_dir().join(format!("grdr-cli-egress-{}", uuid::Uuid::now_v7().simple()));
    fs::create_dir_all(&dir)?;

    let out = run_cli(&["egress", "--isolated", "--json"], &dir)?;
    check(out.status.success(), &String::from_utf8_lossy(&out.stderr))?;
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    check(
        doc.get("isolated").and_then(|v| v.as_bool()) == Some(true),
        "expected isolated=true",
    )?;
    check(
        doc.get("destinations")
            .and_then(|v| v.as_array())
            .is_some_and(Vec::is_empty),
        "expected empty isolated destinations",
    )?;

    for bad in [
        "https://siem.outside.example/ingest",
        "https://evil.com?.airgap.test",
        "https://evil.com#x.airgap.test",
        "https://evil.com\\@ok.airgap.test",
        "http://2130706433/",
        "https://[::ffff:169.254.169.254]/latest",
    ] {
        let denied = run_cli(
            &[
                "server",
                "egress",
                "--isolated",
                "--allow",
                ".airgap.test",
                "--sink",
                bad,
                "--json",
            ],
            &dir,
        )?;
        check(
            !denied.status.success(),
            &format!("expected failure for {bad}"),
        )?;
    }

    let allowed = run_cli(
        &[
            "server",
            "egress",
            "--isolated",
            "--allow",
            ".airgap.test",
            "--mirror",
            "https://mirror.airgap.test:8443",
            "--json",
        ],
        &dir,
    )?;
    check(allowed.status.success(), "expected allowed mirror success")?;

    let v6_cidr_ok = run_cli(
        &[
            "server",
            "egress",
            "--isolated",
            "--allow",
            "10.77.0.0/16",
            "--sink",
            "https://[::ffff:10.77.2.15]:9000",
            "--json",
        ],
        &dir,
    )?;
    check(
        v6_cidr_ok.status.success(),
        "expected IPv4-mapped CIDR match",
    )?;

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

const BUILD_TIME: &str = "2026-11-01T00:00:00Z";

/// The files one project ceremony run leaves behind, under the request in
/// `deploy/release/ceremony/ceremony.toml`.
struct CeremonyFiles {
    work: PathBuf,
    draft: PathBuf,
    root: PathBuf,
    transcript: PathBuf,
    fingerprint: String,
    ceremony_id: String,
    kind: String,
    expires_days: String,
    /// `(role, environment)` of every custodian key, in request order.
    custodians: Vec<(String, String)>,
    /// `(role, environment, contribution_sha256)` emitted by `--phase contribute --json`.
    contribution_digests: Vec<(String, String, String)>,
    /// The custodians that hold a root key of the draft and signed it.
    signers: Vec<(String, String)>,
}

impl CeremonyFiles {
    /// `role`'s private key file, inside its own environment's directory.
    fn key(&self, role: &str) -> Result<PathBuf, Box<dyn Error>> {
        let (_, env) = self
            .custodians
            .iter()
            .find(|(r, _)| r == role)
            .ok_or_else(|| format!("the ceremony request has no `{role}` custodian"))?;
        Ok(self.work.join(format!("envs/{env}/{role}/{role}.key")))
    }
}

fn ceremony_step(dir: &Path, args: &[&str]) -> Result<Output, Box<dyn Error>> {
    let mut full = vec!["server", "keys", "init", "--ceremony"];
    full.extend_from_slice(args);
    let out = run_cli(&full, dir)?;
    check(out.status.success(), &String::from_utf8_lossy(&out.stderr))?;
    Ok(out)
}

/// Runs the committed ceremony request through the CLI exactly as the root ceremony workflow
/// does: each custodian key in its own directory under its environment, the draft from the
/// public contributions, a signature from every root-key custodian, then combine.
fn run_project_ceremony(dir: &Path) -> Result<CeremonyFiles, Box<dyn Error>> {
    let request: toml::Value = toml::from_str(&fs::read_to_string(
        repo_root().join("deploy/release/ceremony/ceremony.toml"),
    )?)?;
    let field = |name: &str| {
        request
            .get(name)
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
            .ok_or_else(|| format!("ceremony.toml has no `{name}`"))
    };
    let work = dir.join("ceremony");
    let mut files = CeremonyFiles {
        draft: work.join("root.draft.json"),
        root: work.join("out/1.root.json"),
        transcript: work.join("out/ceremony-transcript.json"),
        work: work.clone(),
        fingerprint: String::new(),
        ceremony_id: field("ceremony_id")?,
        kind: field("kind")?,
        expires_days: field("expires_days")?,
        custodians: Vec::new(),
        contribution_digests: Vec::new(),
        signers: Vec::new(),
    };
    for custodian in request
        .get("custodians")
        .and_then(|c| c.as_array())
        .ok_or("ceremony.toml lists no custodians")?
    {
        let text = |name: &str| {
            custodian
                .get(name)
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .ok_or_else(|| format!("custodian without `{name}`"))
        };
        files.custodians.push((text("role")?, text("environment")?));
    }
    let mut draft_args = vec![
        "--phase".to_owned(),
        "draft".into(),
        "--kind".into(),
        files.kind.clone(),
        "--ceremony-id".into(),
        files.ceremony_id.clone(),
        "--expires-days".into(),
        files.expires_days.clone(),
    ];
    for (role, env) in &files.custodians {
        let out = work.join(format!("contributions/{role}.json"));
        let contrib_out = ceremony_step(
            dir,
            &[
                "--phase",
                "contribute",
                "--kind",
                &files.kind,
                "--ceremony-id",
                &files.ceremony_id,
                "--role",
                role,
                "--environment",
                env,
                "--key-dir",
                p_str(&work.join(format!("envs/{env}/{role}")))?,
                "--out",
                p_str(&out)?,
                "--json",
            ],
        )?;
        let contrib_doc: serde_json::Value = serde_json::from_slice(&contrib_out.stdout)?;
        let digest = contrib_doc
            .get("contribution_sha256")
            .and_then(|v| v.as_str())
            .ok_or("contribute --json printed no contribution_sha256")?
            .to_owned();
        let parsed_contrib: grdr_update::CeremonyContribution =
            serde_json::from_slice(&fs::read(&out)?)?;
        check(
            digest == parsed_contrib.sha256()?,
            "contribute --json contribution_sha256 mismatch",
        )?;
        files
            .contribution_digests
            .push((role.clone(), env.clone(), digest));
        draft_args.extend(["--contribution".to_owned(), p_str(&out)?.to_owned()]);
    }
    draft_args.extend(["--out".to_owned(), p_str(&files.draft)?.to_owned()]);
    ceremony_step(
        dir,
        &draft_args.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;

    let draft: serde_json::Value = serde_json::from_slice(&fs::read(&files.draft)?)?;
    let root_kids = draft
        .pointer("/root/roles/root/key_ids")
        .and_then(|v| v.as_array())
        .ok_or("the draft has no root role")?;
    for contribution in draft
        .get("contributions")
        .and_then(|v| v.as_array())
        .ok_or("the draft lists no contributions")?
    {
        let text = |name: &str| contribution.get(name).and_then(|v| v.as_str());
        if let (Some(role), Some(env), Some(kid)) = (
            text("role"),
            text("environment"),
            contribution.get("key_id"),
        ) && root_kids.contains(kid)
        {
            files.signers.push((role.to_owned(), env.to_owned()));
        }
    }
    let mut combine = vec![
        "--phase".to_owned(),
        "combine".into(),
        "--draft".into(),
        p_str(&files.draft)?.to_owned(),
    ];
    for (role, env) in &files.signers {
        let out = sign_as(dir, &files, role, env)?;
        check(out.status.success(), &String::from_utf8_lossy(&out.stderr))?;
        combine.extend([
            "--signature".to_owned(),
            p_str(&signature_path(&files, role))?.to_owned(),
        ]);
    }
    combine.extend([
        "--out-dir".to_owned(),
        p_str(&work.join("out"))?.to_owned(),
        "--json".into(),
    ]);
    let out = ceremony_step(dir, &combine.iter().map(String::as_str).collect::<Vec<_>>())?;
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    files.fingerprint = doc
        .get("root_fingerprint")
        .and_then(|v| v.as_str())
        .ok_or("ceremony printed no fingerprint")?
        .to_owned();
    Ok(files)
}

fn signature_path(files: &CeremonyFiles, role: &str) -> PathBuf {
    files.work.join(format!("signatures/{role}.json"))
}

/// Runs the sign round as `role` in `env` over the ceremony's draft.
fn sign_as(
    dir: &Path,
    files: &CeremonyFiles,
    role: &str,
    env: &str,
) -> Result<Output, Box<dyn Error>> {
    sign_draft_as(dir, files, &files.draft, &files.expires_days, role, env)
}

fn sign_draft_as(
    dir: &Path,
    files: &CeremonyFiles,
    draft: &Path,
    expires_days: &str,
    role: &str,
    env: &str,
) -> Result<Output, Box<dyn Error>> {
    let key_dir = files.key(role)?;
    let key_dir = key_dir.parent().ok_or("key file without a directory")?;
    let sig_path = signature_path(files, role);
    let mut env_bindings = Vec::new();
    for (cust_role, cust_env) in &files.custodians {
        if cust_env == env {
            let key_path = files.key(cust_role)?;
            env_bindings.push(format!("{cust_role}={}", p_str(&key_path)?));
        }
    }
    let mut args = vec![
        "server",
        "keys",
        "init",
        "--ceremony",
        "--phase",
        "sign",
        "--kind",
        &files.kind,
        "--ceremony-id",
        &files.ceremony_id,
        "--expires-days",
        expires_days,
        "--role",
        role,
        "--environment",
        env,
        "--key-dir",
        p_str(key_dir)?,
        "--draft",
        p_str(draft)?,
        "--out",
        p_str(&sig_path)?,
    ];
    for binding in &env_bindings {
        args.push("--env-key");
        args.push(binding);
    }
    run_cli(&args, dir)
}

fn private_test_base_dir() -> PathBuf {
    #[cfg(unix)]
    {
        for key in ["XDG_RUNTIME_DIR", "HOME"] {
            if let Some(val) = std::env::var_os(key) {
                let candidate = PathBuf::from(val);
                if candidate.is_absolute()
                    && grdr_peer_os::fs_open::check_no_ancestor_symlinks(&candidate).is_ok()
                    && grdr_peer_os::fs_open::open_nofollow_dir(&candidate)
                        .and_then(|dir| {
                            grdr_peer_os::fs_open::verify_open_dir_trust(&dir, &candidate, false)
                        })
                        .is_ok()
                {
                    return candidate;
                }
            }
        }
    }
    #[cfg(windows)]
    {
        for key in ["LOCALAPPDATA", "USERPROFILE"] {
            if let Some(val) = std::env::var_os(key) {
                let candidate = PathBuf::from(val);
                if candidate.is_absolute() && candidate.is_dir() {
                    return candidate;
                }
            }
        }
    }
    std::env::temp_dir()
}

fn verify_end_to_end_ops_cli_flow() -> Result<(), Box<dyn Error>> {
    let dir =
        private_test_base_dir().join(format!("grdr-cli-e2e-{}", uuid::Uuid::now_v7().simple()));
    fs::create_dir_all(&dir)?;
    let packs_dir = repo_root().join("packs");
    let tar_path = dir.join("grdr-airgap-0.1.0.tar");

    let ceremony = run_project_ceremony(&dir)?;
    let tar_manifest = format!("{}.manifest.json", p_str(&tar_path)?);

    // Without --project-root, build only stages the manifest and writes no bundle.
    let staged = run_cli(
        &[
            "airgap",
            "build",
            "--packs-dir",
            p_str(&packs_dir)?,
            "--out",
            p_str(&tar_path)?,
            "--created-at",
            BUILD_TIME,
            "--json",
        ],
        &dir,
    )?;
    check(
        staged.status.success(),
        &String::from_utf8_lossy(&staged.stderr),
    )?;
    let staged_doc: serde_json::Value = serde_json::from_slice(&staged.stdout)?;
    let staged_sha = staged_doc
        .get("manifest_sha256")
        .and_then(|v| v.as_str())
        .ok_or("staging printed no manifest digest")?
        .to_owned();
    check(
        !tar_path.exists() && Path::new(&tar_manifest).is_file(),
        "staging must write the manifest and no bundle",
    )?;

    let tar_targets = format!("{}.targets.json", p_str(&tar_path)?);
    // Each custodian signs the staged manifest with its binaries key and the staged targets with
    // its targets key, each in its own environment.
    let mut signatures = Vec::new();
    let mut targets_signatures = Vec::new();
    for custodian in ["release-signer", "rebuilder"] {
        for (command, staged, role, signed) in [
            ("sign-manifest", None, "binaries", &mut signatures),
            (
                "sign-targets",
                Some(&tar_targets),
                "targets",
                &mut targets_signatures,
            ),
        ] {
            let out = dir.join(format!("{custodian}.{role}-signature.json"));
            let key = ceremony.key(&format!("{custodian}-{role}"))?;
            let mut args = vec!["airgap", command];
            if let Some(targets) = staged {
                args.extend(["--targets", targets.as_str()]);
            }
            args.extend([
                "--manifest",
                &tar_manifest,
                "--expected-manifest-sha256",
                &staged_sha,
                "--key",
                p_str(&key)?,
                "--out",
                p_str(&out)?,
            ]);
            let sign = run_cli(&args, &dir)?;
            check(
                sign.status.success(),
                &String::from_utf8_lossy(&sign.stderr),
            )?;
            signed.push(out);
        }
    }
    let online_keys = [
        ceremony.key("release-signer-snapshot")?,
        ceremony.key("release-signer-timestamp")?,
    ];

    let assemble_args =
        |fingerprint: &str, sigs: &[PathBuf]| -> Result<Vec<String>, Box<dyn Error>> {
            let mut args: Vec<String> = [
                "airgap",
                "build",
                "--packs-dir",
                p_str(&packs_dir)?,
                "--out",
                p_str(&tar_path)?,
                "--created-at",
                BUILD_TIME,
                "--project-root",
                p_str(&ceremony.root)?,
                "--expected-root-fingerprint",
                fingerprint,
                "--json",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
            for key in &online_keys {
                args.extend(["--tuf-key".to_owned(), p_str(key)?.to_owned()]);
            }
            for sig in &targets_signatures {
                args.extend(["--targets-signature".to_owned(), p_str(sig)?.to_owned()]);
            }
            for sig in sigs {
                args.push("--manifest-signature".into());
                args.push(p_str(sig)?.to_owned());
            }
            Ok(args)
        };
    let run_assemble = |fingerprint: &str, sigs: &[PathBuf]| -> Result<Output, Box<dyn Error>> {
        let args = assemble_args(fingerprint, sigs)?;
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_cli(&refs, &dir)
    };
    check(
        !run_assemble("fp_not_the_ceremony_root", &signatures)?
            .status
            .success(),
        "assembling against another root fingerprint must fail",
    )?;
    check(
        !run_assemble(
            &ceremony.fingerprint,
            signatures.get(..1).ok_or("missing signature")?,
        )?
        .status
        .success(),
        "one custodian signature must not meet the 2-of-2 threshold",
    )?;
    check(
        !tar_path.exists(),
        "a refused assembly must leave no bundle behind",
    )?;
    let build = run_assemble(&ceremony.fingerprint, &signatures)?;
    check(
        build.status.success(),
        &String::from_utf8_lossy(&build.stderr),
    )?;
    let build_doc: serde_json::Value = serde_json::from_slice(&build.stdout)?;
    let fp = build_doc
        .get("root_fingerprint")
        .and_then(|v| v.as_str())
        .ok_or("missing root_fingerprint")?
        .to_owned();
    check(
        fp == ceremony.fingerprint,
        "the bundle must carry the ceremony root, not a new one",
    )?;
    let manifest_sha = build_doc
        .get("manifest_sha256")
        .and_then(|v| v.as_str())
        .ok_or("missing manifest_sha256")?
        .to_owned();

    // Verify without any pinned root must fail (never trusts the bundle's embedded root).
    let no_anchor = run_cli(
        &[
            "airgap",
            "verify",
            "--bundle",
            p_str(&tar_path)?,
            "--accept-terms",
            &manifest_sha,
            "--json",
        ],
        &dir,
    )?;
    check(
        !no_anchor.status.success(),
        "verify without trust anchor must fail",
    )?;

    let embedded_only = run_cli(
        &[
            "airgap",
            "verify",
            "--bundle",
            p_str(&tar_path)?,
            "--expected-fingerprint",
            &fp,
            "--accept-terms",
            &manifest_sha,
            "--json",
        ],
        &dir,
    )?;
    check(
        !embedded_only.status.success(),
        "verify without --root or pinned state-dir must refuse embedded bundle root",
    )?;

    let no_terms = run_cli(
        &[
            "airgap",
            "verify",
            "--bundle",
            p_str(&tar_path)?,
            "--root",
            p_str(&ceremony.root)?,
            "--expected-fingerprint",
            &fp,
            "--json",
        ],
        &dir,
    )?;
    check(
        !no_terms.status.success(),
        "verify without accept-terms must fail",
    )?;

    // Trailing smuggled bytes appended after zero tar EOF blocks must fail.
    let trailing_tar = dir.join("trailing.tar");
    let mut raw_tar = fs::read(&tar_path)?;
    raw_tar.extend_from_slice(&[b'X'; 512]);
    fs::write(&trailing_tar, &raw_tar)?;
    let trailing_res = run_cli(
        &[
            "airgap",
            "verify",
            "--bundle",
            p_str(&trailing_tar)?,
            "--root",
            p_str(&ceremony.root)?,
            "--expected-fingerprint",
            &fp,
            "--accept-terms",
            &manifest_sha,
            "--json",
        ],
        &dir,
    )?;
    check(
        !trailing_res.status.success(),
        "tar with trailing non-zero payload must fail",
    )?;

    let extract_dir = dir.join("verified");
    let ok_verify = run_cli(
        &[
            "airgap",
            "verify",
            "--bundle",
            p_str(&tar_path)?,
            "--root",
            p_str(&ceremony.root)?,
            "--expected-fingerprint",
            &fp,
            "--accept-terms",
            &manifest_sha,
            "--extract",
            p_str(&extract_dir)?,
            "--json",
        ],
        &dir,
    )?;
    check(
        ok_verify.status.success(),
        &String::from_utf8_lossy(&ok_verify.stderr),
    )?;
    check(
        extract_dir
            .join("packs/essentials/rules/essentials.cedar")
            .is_file(),
        "extracted cedar policy missing",
    )?;
    for rel in [
        "packs/detections/signature.json",
        "packs/essentials/signature.json",
        "packs/compliance/signature.json",
    ] {
        check(
            extract_dir.join(rel).is_file(),
            &format!("extracted signature missing: {rel}"),
        )?;
    }

    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let audit_path = state_dir.join("audit.log.jsonl");
    write_valid_chain_log(&audit_path, "rcp_cli_valid_01")?;

    let cfg_path = dir.join("cfg.json");
    let synthetic_secret = ["sk-", "cli", "canary", "001122"].concat();
    let synthetic_ph = ["grdr_ph_", "cliCanary88"].concat();
    let synthetic_pat = ["github_pat_", "cliTestToken9988"].concat();
    let synthetic_dsn = ["postgres://alice:", "dsnSecretPwd", "@db:5432/grdr"].concat();
    let synthetic_jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl";
    let synthetic_pem = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQY=\n-----END PRIVATE KEY-----";
    fs::write(
        &cfg_path,
        serde_json::to_vec(&serde_json::json!({
            "note": "disk_free ok; task-123 ok",
            "api_token": synthetic_secret,
            "ph_note": synthetic_ph,
            "kv_note": "password=inlineSecret99; Authorization: Token tokCli44",
            "note_auth": format!("bearer {synthetic_pat}"),
            "db_url": synthetic_dsn,
            "jwt_sample": format!("tok={synthetic_jwt}"),
            "pem_sample": synthetic_pem,
            "workspace": dir.join("repo").display().to_string(),
        }))?,
    )?;
    let key_path = dir.join("device.key");
    let sup_tar = dir.join("support.tar");
    let preview = run_cli(
        &[
            "support-bundle",
            "--preview",
            "--config-file",
            p_str(&cfg_path)?,
            "--state-dir",
            p_str(&state_dir)?,
            "--key-file",
            p_str(&key_path)?,
            "--out",
            p_str(&sup_tar)?,
            "--json",
        ],
        &dir,
    )?;
    check(
        preview.status.success(),
        &String::from_utf8_lossy(&preview.stderr),
    )?;
    let preview_str = String::from_utf8_lossy(&preview.stdout);
    check(
        preview_str.contains("disk_free ok; task-123 ok"),
        "benign disk_free/task-123 text was corrupted",
    )?;
    for needle in [
        synthetic_secret.as_str(),
        synthetic_ph.as_str(),
        synthetic_pat.as_str(),
        "inlineSecret99",
        "tokCli44",
        "dsnSecretPwd",
        synthetic_jwt,
        "BEGIN PRIVATE KEY",
    ] {
        check(
            !preview_str.contains(needle),
            "support bundle leaked secret",
        )?;
    }
    check(
        preview_str.contains("rcp_cli_valid_01"),
        "support bundle did not include redacted journal entries",
    )?;
    let sup_doc: serde_json::Value = serde_json::from_slice(&preview.stdout)?;
    let dev_fp = sup_doc
        .get("deployment_fingerprint")
        .and_then(|v| v.as_str())
        .ok_or("missing deployment_fingerprint")?
        .to_owned();

    let inspect = run_cli(
        &[
            "support-bundle",
            "--inspect",
            p_str(&sup_tar)?,
            "--fingerprint",
            &dev_fp,
            "--json",
        ],
        &dir,
    )?;
    check(inspect.status.success(), "support bundle inspect failed")?;

    let ev_bundle = dir.join("evidence.json");
    let export = run_cli(
        &[
            "comply",
            "export",
            "--format",
            "bundle",
            "--audit-log",
            p_str(&audit_path)?,
            "--key-file",
            p_str(&key_path)?,
            "--out",
            p_str(&ev_bundle)?,
            "--json",
        ],
        &dir,
    )?;
    check(export.status.success(), "comply export failed")?;

    let verify_ev = run_cli(
        &[
            "comply",
            "verify",
            "--bundle",
            p_str(&ev_bundle)?,
            "--fingerprint",
            &dev_fp,
            "--json",
        ],
        &dir,
    )?;
    check(verify_ev.status.success(), "comply verify failed")?;

    let bad_audit = dir.join("bad-audit.log.jsonl");
    fs::write(
        &bad_audit,
        b"{\"receipt_id\":\"rcp_fake\",\"prev_hash\":\"bad\",\"entry_hash\":\"bad\"}\n",
    )?;
    let bad_comply = run_cli(
        &[
            "comply",
            "evidence",
            "--audit-log",
            p_str(&bad_audit)?,
            "--json",
        ],
        &dir,
    )?;
    check(
        !bad_comply.status.success(),
        "comply evidence must reject tampered audit log",
    )?;

    let rfp = run_cli(
        &[
            "comply",
            "rfp",
            "--audit-log",
            p_str(&audit_path)?,
            "--topology",
            "server-available",
            "--json",
        ],
        &dir,
    )?;
    check(rfp.status.success(), "comply rfp failed")?;
    let rfp_doc: serde_json::Value = serde_json::from_slice(&rfp.stdout)?;
    check(
        rfp_doc.get("release_gate_passed").and_then(|v| v.as_bool()) == Some(false),
        "rfp without --acceptance-report must fail release gate",
    )?;
    let all_red = rfp_doc
        .get("items")
        .and_then(|v| v.as_array())
        .is_some_and(|items| {
            items.len() == 17
                && items
                    .iter()
                    .all(|it| it.get("test_green") == Some(&serde_json::Value::Bool(false)))
        });
    check(
        all_red,
        "all T1..T17 test_green must be false without --acceptance-report",
    )?;

    let key_file = dir.join("enrol.key");
    fs::write(&key_file, b"airgap-anchor-secret")?;
    for bad_origin in [
        "http://server.airgap.test:8443",
        "https://[::ffff:169.254.169.254]/latest",
        "https://100.100.100.200/latest",
        "https://metadata.google.internal/",
    ] {
        let bad_join = run_cli(
            &[
                "join",
                bad_origin,
                "--key-file",
                p_str(&key_file)?,
                "--json",
            ],
            &dir,
        )?;
        check(
            !bad_join.status.success(),
            &format!("expected join failure for {bad_origin}"),
        )?;
    }

    // The server cannot be reached, so the key is never proven and never handed to the service.
    let unreachable = run_cli(
        &[
            "join",
            "https://server.airgap.test:8443",
            "--key-file",
            p_str(&key_file)?,
            "--network-mode",
            "isolated",
            "--allow",
            ".airgap.test",
            "--json",
        ],
        &dir,
    )?;
    check(
        !unreachable.status.success(),
        "join must fail when the server cannot verify the key",
    )?;
    check(
        key_file.exists(),
        "the key file must stay when the join does not complete",
    )?;
    let outside_allow_list = run_cli(
        &[
            "join",
            "https://server.airgap.test:8443",
            "--key-file",
            p_str(&key_file)?,
            "--network-mode",
            "isolated",
            "--allow",
            ".other.test",
            "--json",
        ],
        &dir,
    )?;
    check(
        !outside_allow_list.status.success(),
        "an isolated join must refuse a server outside the allow list",
    )?;

    let protect = run_cli(
        &[
            "protect",
            "--from",
            p_str(&tar_path)?,
            "--root",
            p_str(&ceremony.root)?,
            "--expected-fingerprint",
            &fp,
            "--accept-terms",
            &manifest_sha,
            "--state-dir",
            p_str(&state_dir)?,
            "--json",
        ],
        &dir,
    )?;
    check(
        !protect.status.success(),
        "packs-only bundle without OS package must fail protect preview",
    )?;
    let protect_err = format!(
        "{}\n{}",
        String::from_utf8_lossy(&protect.stdout),
        String::from_utf8_lossy(&protect.stderr)
    );
    check(
        protect_err.contains("GRDR-ENROL-0016"),
        "packs-only protect refusal must report GRDR-ENROL-0016",
    )?;
    let protect_apply = run_cli(
        &[
            "protect",
            "--from",
            p_str(&tar_path)?,
            "--root",
            p_str(&ceremony.root)?,
            "--expected-fingerprint",
            &fp,
            "--accept-terms",
            &manifest_sha,
            "--state-dir",
            p_str(&state_dir)?,
            "--apply",
            "--json",
        ],
        &dir,
    )?;
    check(
        !protect_apply.status.success(),
        "packs-only protect --apply without OS package must fail",
    )?;
    check(
        !state_dir.join("enrolment-state.json").exists(),
        "protect --apply must not write enrolment-state.json",
    )?;

    let no_src_dir = dir.join("protect-no-source");
    fs::create_dir_all(&no_src_dir)?;
    fs::write(
        no_src_dir.join("install.toml"),
        "[updates]\nenabled = false\n",
    )?;
    let no_src = run_cli(
        &["protect", "--state-dir", p_str(&no_src_dir)?, "--json"],
        &dir,
    )?;
    check(
        !no_src.status.success(),
        "protect with no package source must exit non-zero",
    )?;
    let no_src_out = format!(
        "{}\n{}",
        String::from_utf8_lossy(&no_src.stdout),
        String::from_utf8_lossy(&no_src.stderr)
    );
    check(
        no_src_out.contains("GRDR-ENROL-0015")
            && no_src_out.contains("--package")
            && no_src_out.contains("--from"),
        "protect with no source must emit GRDR-ENROL-0015 naming package sources",
    )?;
    check(
        fs::read_dir(&no_src_dir)?.count() == 1,
        "protect with no source must write no files",
    )?;

    #[cfg(unix)]
    {
        let sym_extract = dir.join("sym-extract");
        fs::create_dir_all(&sym_extract)?;
        std::os::unix::fs::symlink("/etc", sym_extract.join("packs"))?;
        let sym_res = run_cli(
            &[
                "airgap",
                "verify",
                "--bundle",
                p_str(&tar_path)?,
                "--root",
                p_str(&ceremony.root)?,
                "--expected-fingerprint",
                &fp,
                "--accept-terms",
                &manifest_sha,
                "--extract",
                p_str(&sym_extract)?,
                "--json",
            ],
            &dir,
        )?;
        check(
            !sym_res.status.success(),
            "airgap extract into symlink target must fail",
        )?;
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Each environment's directory holds exactly the key files of its own custodians, and no other
/// environment holds any of them, so no round brought keys of two environments onto one machine.
fn check_environments_hold_only_their_own_keys(
    files: &CeremonyFiles,
) -> Result<(), Box<dyn Error>> {
    let envs = files.work.join("envs");
    for (role, env) in &files.custodians {
        let env_dir = envs.join(env);
        let mut held = Vec::new();
        for file in walk_files(&env_dir)? {
            held.push(
                file.strip_prefix(&env_dir)?
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
        held.sort();
        let mut expected: Vec<String> = files
            .custodians
            .iter()
            .filter(|(_, e)| e == env)
            .map(|(r, _)| format!("{r}/{r}.key"))
            .collect();
        expected.sort();
        check(
            held == expected,
            &format!("environment {env} must hold only {expected:?}, found {held:?}"),
        )?;
        let own_key = fs::read(files.key(role)?)?;
        for (_, other_env) in files.custodians.iter().filter(|(_, e)| e != env) {
            for file in walk_files(&envs.join(other_env))? {
                check(
                    !contains(&fs::read(&file)?, &own_key),
                    &format!("environment {other_env} holds {role}'s private key"),
                )?;
            }
        }
    }
    Ok(())
}

/// The contributions, draft, signatures, root and transcript are public and carry no key.
fn check_public_outputs_hold_no_key(files: &CeremonyFiles) -> Result<(), Box<dyn Error>> {
    let envs = files.work.join("envs");
    for (role, _) in &files.custodians {
        let key = fs::read(files.key(role)?)?;
        for file in walk_files(&files.work)? {
            if file.starts_with(&envs) {
                continue;
            }
            check(
                !contains(&fs::read(&file)?, &key),
                &format!("{} holds {role}'s private key", file.display()),
            )?;
        }
    }
    Ok(())
}

/// A custodian signs only the draft its own terms produce, only as the environment it
/// contributed from, and one environment alone never completes the root.
fn check_sign_refusals(dir: &Path, files: &CeremonyFiles) -> Result<(), Box<dyn Error>> {
    let (role, env) = files.signers.first().ok_or("the draft has no signers")?;
    let (_, other_env) = files
        .signers
        .iter()
        .find(|(_, e)| e != env)
        .ok_or("the root needs signers from two environments")?;
    let signature = fs::read(signature_path(files, role))?;
    check(
        !sign_as(dir, files, role, other_env)?.status.success(),
        "a custodian must not sign as another environment",
    )?;
    check(
        !sign_draft_as(dir, files, &files.draft, "1", role, env)?
            .status
            .success(),
        "a custodian must not sign a draft with another expiry than its request",
    )?;
    let mut tampered: serde_json::Value = serde_json::from_slice(&fs::read(&files.draft)?)?;
    *tampered
        .pointer_mut("/root/roles/root/threshold")
        .ok_or("the draft has no root threshold")? = 1.into();
    let tampered_path = files.work.join("tampered.draft.json");
    fs::write(&tampered_path, serde_json::to_vec(&tampered)?)?;
    check(
        !sign_draft_as(dir, files, &tampered_path, &files.expires_days, role, env)?
            .status
            .success(),
        "a custodian must not sign a draft it did not agree to",
    )?;
    check(
        fs::read(signature_path(files, role))? == signature,
        "a refused sign round must leave the earlier signature untouched",
    )?;
    let now = jiff::Timestamp::now();
    let expires_days_num: i64 = files.expires_days.parse()?;
    let future_created = jiff::Timestamp::from_second(now.as_second() + 86_400)?;
    let future_expires =
        jiff::Timestamp::from_second(future_created.as_second() + expires_days_num * 86_400)?;
    let mut future_draft: serde_json::Value = serde_json::from_slice(&fs::read(&files.draft)?)?;
    *future_draft
        .get_mut("created_at")
        .ok_or("the draft has no created_at")? = future_created.to_string().into();
    *future_draft
        .pointer_mut("/root/expires")
        .ok_or("the draft has no root expires")? = future_expires.to_string().into();
    let future_path = files.work.join("future.draft.json");
    fs::write(&future_path, serde_json::to_vec(&future_draft)?)?;
    check(
        !sign_draft_as(dir, files, &future_path, &files.expires_days, role, env)?
            .status
            .success(),
        "a custodian must not sign a draft with a future created_at",
    )?;

    let skew_created = jiff::Timestamp::from_second(now.as_second() + 120)?;
    let past_request_expires =
        jiff::Timestamp::from_second(skew_created.as_second() + expires_days_num * 86_400)?;
    let mut past_request_draft: serde_json::Value =
        serde_json::from_slice(&fs::read(&files.draft)?)?;
    *past_request_draft
        .get_mut("created_at")
        .ok_or("the draft has no created_at")? = skew_created.to_string().into();
    *past_request_draft
        .pointer_mut("/root/expires")
        .ok_or("the draft has no root expires")? = past_request_expires.to_string().into();
    let past_request_path = files.work.join("past-request.draft.json");
    fs::write(&past_request_path, serde_json::to_vec(&past_request_draft)?)?;
    check(
        !sign_draft_as(
            dir,
            files,
            &past_request_path,
            &files.expires_days,
            role,
            env,
        )?
        .status
        .success(),
        "a custodian must not sign a draft expiring beyond now + expires_days",
    )?;

    let (rs_role, rs_env) = files
        .signers
        .iter()
        .find(|(_, e)| e == "release-signer")
        .ok_or("the draft has no release-signer root signer")?;
    let rs_signature = fs::read(signature_path(files, rs_role))?;
    let rogue_key = grdr_crypto::SigningKeypair::generate()?;
    let mut sub_draft: serde_json::Value = serde_json::from_slice(&fs::read(&files.draft)?)?;
    let mut replaced_kid = String::new();
    for entry in sub_draft
        .get_mut("contributions")
        .and_then(|v| v.as_array_mut())
        .ok_or("the draft has no contributions")?
    {
        if entry.get("role").and_then(|v| v.as_str()) == Some("release-signer-content") {
            replaced_kid = entry
                .get("key_id")
                .and_then(|v| v.as_str())
                .ok_or("contribution without key_id")?
                .to_owned();
            *entry.get_mut("key_id").ok_or("no key_id")? = rogue_key.key_id().into();
            *entry.get_mut("public_key_b64").ok_or("no public_key_b64")? =
                rogue_key.public_key_b64().into();
        }
    }
    check(
        !replaced_kid.is_empty(),
        "draft missing release-signer-content",
    )?;
    if let Some(keys) = sub_draft
        .pointer_mut("/root/keys")
        .and_then(|v| v.as_object_mut())
        && let Some(mut key_obj) = keys.remove(&replaced_kid)
    {
        if let Some(obj) = key_obj.as_object_mut() {
            obj.insert("key_id".into(), rogue_key.key_id().into());
            obj.insert("public_key_b64".into(), rogue_key.public_key_b64().into());
        }
        keys.insert(rogue_key.key_id().to_owned(), key_obj);
    }
    if let Some(kids) = sub_draft
        .pointer_mut("/root/roles/content/key_ids")
        .and_then(|v| v.as_array_mut())
    {
        for kid in kids {
            if kid.as_str() == Some(replaced_kid.as_str()) {
                *kid = rogue_key.key_id().into();
            }
        }
    }
    let sub_path = files.work.join("sub-non-root.draft.json");
    fs::write(&sub_path, serde_json::to_vec(&sub_draft)?)?;
    check(
        !sign_draft_as(dir, files, &sub_path, &files.expires_days, rs_role, rs_env)?
            .status
            .success(),
        "a custodian must not sign a draft with a substituted non-root contribution",
    )?;
    let rs_key_dir = files.key(rs_role)?;
    let rs_key_dir = rs_key_dir.parent().ok_or("no key dir")?;
    let rs_key_dir_str = p_str(rs_key_dir)?;
    let draft_str = p_str(&files.draft)?;
    let sign_base = |kind: Option<&str>, out_path: &Path| -> Result<Vec<String>, Box<dyn Error>> {
        let mut args: Vec<String> = ["server", "keys", "init", "--ceremony", "--phase", "sign"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        if let Some(k) = kind {
            args.extend(["--kind".into(), k.to_owned()]);
        }
        args.extend([
            "--ceremony-id".into(),
            files.ceremony_id.clone(),
            "--expires-days".into(),
            files.expires_days.clone(),
            "--role".into(),
            rs_role.to_owned(),
            "--environment".into(),
            rs_env.to_owned(),
            "--key-dir".into(),
            rs_key_dir_str.to_owned(),
            "--draft".into(),
            draft_str.to_owned(),
            "--out".into(),
            p_str(out_path)?.to_owned(),
        ]);
        Ok(args)
    };
    let run_str_cli = |args: &[String]| -> Result<Output, Box<dyn Error>> {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_cli(&refs, dir)
    };

    let no_kind = sign_base(None, &files.work.join("rejected-no-kind.json"))?;
    check(
        !run_str_cli(&no_kind)?.status.success(),
        "sign without --kind must fail",
    )?;

    let mut wrong_kind = sign_base(
        Some("deployment"),
        &files.work.join("rejected-wrong-kind.json"),
    )?;
    for (r, e) in &files.custodians {
        if e == rs_env {
            wrong_kind.extend([
                "--env-key".into(),
                format!("{r}={}", p_str(&files.key(r)?)?),
            ]);
        }
    }
    check(
        !run_str_cli(&wrong_kind)?.status.success(),
        "sign with mismatched --kind must fail",
    )?;

    let digest_bindings: Vec<String> = files
        .contribution_digests
        .iter()
        .filter(|(c_role, c_env, _)| c_env == rs_env && c_role != rs_role)
        .map(|(c_role, _, digest)| format!("{c_role}={}", digest.to_ascii_uppercase()))
        .collect();
    let digest_sig_out = files.work.join("digest-sign.json");
    let mut digest_args = sign_base(Some(&files.kind), &digest_sig_out)?;
    for binding in &digest_bindings {
        digest_args.extend(["--contribution-digest".into(), binding.clone()]);
    }
    let digest_ok = run_str_cli(&digest_args)?;
    check(
        digest_ok.status.success(),
        &String::from_utf8_lossy(&digest_ok.stderr),
    )?;
    check(
        fs::read(&digest_sig_out)? == rs_signature,
        "signing with verified --contribution-digest must produce the same signature",
    )?;

    for bad_digest in [
        "missing-equals".to_owned(),
        "release-signer-content=abcd".to_owned(),
        format!("release-signer-content={}z", "a".repeat(63)),
    ] {
        let mut bad_args = digest_args.clone();
        bad_args.extend(["--contribution-digest".into(), bad_digest.clone()]);
        check(
            !run_str_cli(&bad_args)?.status.success(),
            &format!("invalid --contribution-digest `{bad_digest}` must fail"),
        )?;
    }

    let wrong_hex = format!("release-signer-content={}", "0".repeat(64));
    let mut wrong_digest_args = sign_base(
        Some(&files.kind),
        &files.work.join("rejected-wrong-digest.json"),
    )?;
    for binding in &digest_bindings {
        let val = if binding.starts_with("release-signer-content=") {
            &wrong_hex
        } else {
            binding
        };
        wrong_digest_args.extend(["--contribution-digest".into(), val.clone()]);
    }
    check(
        !run_str_cli(&wrong_digest_args)?.status.success(),
        "mismatched --contribution-digest must fail",
    )?;

    let mut conflict_args = sign_base(
        Some(&files.kind),
        &files.work.join("rejected-conflict.json"),
    )?;
    conflict_args.extend([
        "--env-key".into(),
        format!(
            "release-signer-content={}",
            p_str(&files.key("release-signer-content")?)?
        ),
        "--contribution-digest".into(),
        wrong_hex,
    ]);
    check(
        !run_str_cli(&conflict_args)?.status.success(),
        "conflicting --env-key and --contribution-digest must fail",
    )?;
    check(
        fs::read(signature_path(files, role))? == signature
            && fs::read(signature_path(files, rs_role))? == rs_signature,
        "refused sign rounds must leave earlier signatures untouched",
    )?;
    let one_signature = run_cli(
        &[
            "server",
            "keys",
            "init",
            "--ceremony",
            "--phase",
            "combine",
            "--draft",
            p_str(&files.draft)?,
            "--signature",
            p_str(&signature_path(files, role))?,
            "--out-dir",
            p_str(&files.work.join("rejected"))?,
        ],
        dir,
    )?;
    check(
        !one_signature.status.success(),
        "one environment alone must not complete the 2-of-2 root",
    )
}

/// The ceremony's root passes both committed-root gates: the Rust separation check and update
/// trust, and `ceremony_tools.py check-root`, which runs `release_tools.validate_tuf_root_doc`
/// and checks the transcript against the committed request.
fn check_root_passes_release_gates(files: &CeremonyFiles) -> Result<(), Box<dyn Error>> {
    let root: grdr_update::SignedMetadata<grdr_update::RootMetadata> =
        serde_json::from_slice(&fs::read(&files.root)?)?;
    grdr_update::check_project_root_separation(&root.signed)?;
    grdr_update::UpdateTrust::new(root, jiff::Timestamp::now())?;
    let Some(python) = python_with_tomllib() else {
        check(
            std::env::var_os("CI").is_none(),
            "CI must run the ceremony root through ceremony_tools.py, but no Python 3.11+ was found",
        )?;
        eprintln!("skipping ceremony_tools.py check-root: no Python 3.11+ on PATH");
        return Ok(());
    };
    let out = Command::new(python)
        .current_dir(repo_root())
        .args(["-I", "-B", "deploy/release/ceremony_tools.py", "check-root"])
        .args(["--root", p_str(&files.root)?])
        .args(["--transcript", p_str(&files.transcript)?])
        .output()?;
    check(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout)
                .contains(&format!("root_fingerprint={}", files.fingerprint)),
        &format!(
            "ceremony_tools.py check-root refused the ceremony root: {}",
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn python_with_tomllib() -> Option<&'static str> {
    ["python3", "python"].into_iter().find(|bin| {
        Command::new(bin)
            .args(["-I", "-c", "import tomllib"])
            .output()
            .is_ok_and(|o| o.status.success())
    })
}

fn walk_files(dir: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            files.extend(walk_files(&path)?);
        } else {
            files.push(path);
        }
    }
    Ok(files)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn verify_site_command_tree_cli_flow() -> Result<(), Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("grdr-cli-site-{}", uuid::Uuid::now_v7().simple()));
    fs::create_dir_all(&dir)?;

    let without_flag = run_cli(
        &[
            "server",
            "keys",
            "init",
            "--phase",
            "contribute",
            "--kind",
            "deployment",
        ],
        &dir,
    )?;
    check(
        !without_flag.status.success()
            && String::from_utf8_lossy(&without_flag.stderr).contains("--ceremony"),
        "keys init without --ceremony must refuse and name the flag",
    )?;

    let ceremony = run_project_ceremony(&dir)?;
    check_environments_hold_only_their_own_keys(&ceremony)?;
    check_sign_refusals(&dir, &ceremony)?;
    check_environments_hold_only_their_own_keys(&ceremony)?;
    check_public_outputs_hold_no_key(&ceremony)?;
    check_root_passes_release_gates(&ceremony)?;

    let missing_origin = run_cli(
        &[
            "server",
            "mirror",
            "sync",
            "--from",
            p_str(&dir.join("no-origin"))?,
            "--mirror-dir",
            p_str(&dir.join("mirror"))?,
            "--root",
            p_str(&ceremony.root)?,
            "--expected-root-fingerprint",
            &ceremony.fingerprint,
        ],
        &dir,
    )?;
    let unpinned = run_cli(
        &[
            "server",
            "mirror",
            "sync",
            "--from",
            p_str(&dir.join("no-origin"))?,
            "--mirror-dir",
            p_str(&dir.join("mirror-unpinned"))?,
            "--root",
            p_str(&ceremony.root)?,
        ],
        &dir,
    )?;
    check(
        !unpinned.status.success()
            && String::from_utf8_lossy(&unpinned.stderr).contains("--expected-root-fingerprint"),
        "bootstrapping a mirror from --root must demand the fingerprint",
    )?;
    check(
        !missing_origin.status.success()
            && String::from_utf8_lossy(&missing_origin.stderr)
                .contains("not found at mirror origin"),
        "mirror sync from an empty origin must fail naming the missing metadata",
    )?;

    for relocated in [
        ["airgap", "server-import"],
        ["airgap", "mirror-sync"],
        ["airgap", "mirror-export"],
        ["airgap", "mirror-vouch"],
        ["airgap", "keys-ceremony"],
        ["airgap", "verify-artefact"],
    ] {
        let old = run_cli(&relocated, &dir)?;
        check(
            !old.status.success()
                && String::from_utf8_lossy(&old.stderr).contains("unrecognized subcommand"),
            &format!("`grdr {}` must be gone", relocated.join(" ")),
        )?;
    }

    for help in [
        &["verify-artefact", "--help"][..],
        &["update", "import", "--help"][..],
        &["server", "airgap", "import", "--help"][..],
        &["server", "mirror", "sync", "--help"][..],
        &["server", "mirror", "export", "--help"][..],
        &["server", "mirror", "vouch", "--help"][..],
    ] {
        let out = run_cli(help, &dir)?;
        check(
            out.status.success(),
            &format!("`grdr {}` must be wired", help.join(" ")),
        )?;
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn cli_egress_isolated_and_server_egress_enforce_allow_list() {
    let res = verify_egress_cli_flow();
    assert!(res.is_ok(), "egress cli flow failed: {res:?}");
}

#[test]
fn cli_airgap_support_bundle_comply_and_enrol_end_to_end() {
    let res = verify_end_to_end_ops_cli_flow();
    assert!(res.is_ok(), "end-to-end ops cli flow failed: {res:?}");
}

#[test]
fn cli_site_commands_use_the_design_names() {
    let res = verify_site_command_tree_cli_flow();
    assert!(res.is_ok(), "site command tree cli flow failed: {res:?}");
}

type MockServerHandle = std::thread::JoinHandle<Result<(), String>>;

fn spawn_mock_local_approvals_server(
    expected_calls: usize,
) -> Result<(String, MockServerHandle), Box<dyn Error>> {
    use grdr_model::{
        ActionClass, ApprovalGrade, ApprovalRequest, ApprovalState, LocalApproval,
        LocalClickApproval,
    };
    use grdr_wire::frame::{WireFrame, WirePayload};
    use grdr_wire::messages::{
        AnswerApprovalFrame, ApprovalAnswer, EndpointServiceKind, GetApprovalFrame, HandoverStage,
        LocalCommandKind, LocalResponseFrame,
    };
    use grdr_wire::peer_auth::{OsPeerClaims, Profile, ServerIdentityPolicy};

    let id = "apr-0196a3bc400070008000000000000002".to_owned();
    let pending = LocalApproval {
        request: ApprovalRequest {
            id: id.clone(),
            receipt_id: "rcp-cli".to_owned(),
            session_id: "sess-cli".to_owned(),
            device_id: "dev-cli".to_owned(),
            device_name: "workstation".to_owned(),
            agent_name: "Claude Code".to_owned(),
            action_class: ActionClass::FileRead,
            target: "/work/report.txt".to_owned(),
            rule_id: "local.review".to_owned(),
            rule_title: "Review reads".to_owned(),
            required_grade: ApprovalGrade::G0,
            reason: "Review required.".to_owned(),
            requested_at: jiff::Timestamp::UNIX_EPOCH,
            state: ApprovalState::Pending {
                expires_at: jiff::Timestamp::from_second(1_900_000_000)?,
            },
        },
        action_digest: "digest-cli".to_owned(),
        retry_token: format!("rty_{:032x}", 2u128),
        binding_code: "123abc".to_owned(),
        click_approval: LocalClickApproval::RequiresUserPresence,
        requested_by: grdr_model::RequesterContainment::Standard,
    };
    let mut contained = pending.clone();
    contained.request.id = "apr-0196a3bc400070008000000000000003".to_owned();
    contained.requested_by = grdr_model::RequesterContainment::Contained;
    let mut denied = pending.clone();
    denied.request.state = ApprovalState::Denied {
        decided_at: jiff::Timestamp::UNIX_EPOCH,
        note: String::new(),
    };
    let expected_get_payload = GetApprovalFrame::request_payload(id.clone());
    let expected_deny_payload =
        AnswerApprovalFrame::request_payload(id.clone(), ApprovalAnswer::Deny);
    let handle_req = move |req: grdr_wire::messages::LocalRequestFrame| -> Result<Vec<u8>, String> {
        match LocalCommandKind::try_from(req.kind).map_err(|e| e.to_string())? {
            LocalCommandKind::ListApprovals => {
                serde_json::to_vec(&vec![pending.clone(), contained.clone()])
                    .map_err(|e| e.to_string())
            }
            LocalCommandKind::GetApproval => {
                if req.payload != expected_get_payload {
                    return Err("unexpected approval id payload".into());
                }
                serde_json::to_vec(&pending).map_err(|e| e.to_string())
            }
            LocalCommandKind::AnswerApproval => {
                if req.payload != expected_deny_payload {
                    return Err("unexpected answer payload".into());
                }
                serde_json::to_vec(&denied).map_err(|e| e.to_string())
            }
            other => Err(format!("unexpected local command {other:?}")),
        }
    };
    static CLI_APRV_TEST_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = CLI_APRV_TEST_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    #[cfg(windows)]
    {
        use grdr_ipc_os::proto_io::ProtoIpcStream;
        use grdr_ipc_os::windows_pipe_server::{WindowsNamedPipeAcceptor, WindowsServerPipeStream};
        use grdr_wire::peer_auth::{Evidence, Refusal, accept_deferred_windows};

        let sid = grdr_peer_os::win_peer::current_process_sid()?;
        let sddl = format!("O:{sid}D:(A;;GA;;;OW)(A;;0x00120083;;;AU)S:(ML;;NW;;;ME)");
        let pipe_name = format!(r"\\.\pipe\grdr-user-cliaprv-{}-{seq}", std::process::id());
        let mut acceptor = WindowsNamedPipeAcceptor::bind(&pipe_name, &sddl)?;
        let handle = std::thread::spawn(move || -> Result<(), String> {
            for _ in 0..expected_calls {
                let link = acceptor
                    .accept(std::time::Duration::from_secs(3))
                    .map_err(|e| e.to_string())?;
                let connected_at = link.connected_at_100ns();
                let (pre_claims, proc_hold) =
                    grdr_peer_os::win_peer::read_windows_pipe_client_pre(link.borrowed_handle())
                        .map_err(|e| e.to_string())?;
                let policy = ServerIdentityPolicy {
                    profile: Profile::User,
                    allowed_client_uids: vec![],
                    allowed_windows_sids: vec![pre_claims.peer_sid.clone()],
                    minimum_integrity_rid: 0x2000,
                    reject_app_container: true,
                    require_start_time_before_connect: true,
                    require_open_as_self_pipe_check: true,
                    require_kernel_peer_token: false,
                };
                let pending_chan =
                    accept_deferred_windows(ProtoIpcStream::new(link), connected_at, &policy)
                        .map_err(|e| e.to_string())?;
                let pid = pre_claims.pid;
                let sid = pre_claims.peer_sid;
                let (mut chan, _) = pending_chan
                    .first_frame_with_claims(
                        EndpointServiceKind::Local,
                        "sha256:test",
                        1,
                        HandoverStage::Normal,
                        1_048_576,
                        Some(move |s: &mut ProtoIpcStream<WindowsServerPipeStream>| {
                            let verified =
                                grdr_peer_os::win_peer::verify_windows_pipe_client_post_read(
                                    s.get_ref().borrowed_handle(),
                                    &proc_hold,
                                    pid,
                                    &sid,
                                )
                                .map_err(|err| {
                                    Refusal::UnauthenticatedPeer(Evidence::MissingPeerToken {
                                        detail: err.to_string(),
                                    })
                                })?;
                            Ok(OsPeerClaims::Windows(verified))
                        }),
                    )
                    .map_err(|e| e.to_string())?;
                let frame = chan.recv_frame().map_err(|e| e.to_string())?;
                let Some(WirePayload::LocalRequest(req)) = frame.payload else {
                    return Err("expected LocalRequest".into());
                };
                let req_id = req.request_id.clone();
                let payload = handle_req(req)?;
                chan.send_frame(WireFrame::with_payload(
                    1,
                    2,
                    WirePayload::LocalResponse(LocalResponseFrame {
                        request_id: req_id,
                        ok: true,
                        error_code: String::new(),
                        message: String::new(),
                        payload,
                        health: None,
                    }),
                ))
                .map_err(|e| e.to_string())?;
            }
            Ok(())
        });
        Ok((pipe_name, handle))
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

        use grdr_ipc_os::LocalEndpointAddress;
        use grdr_ipc_os::proto_io::ProtoIpcStream;
        use grdr_ipc_os::transport::{Acceptor, FixedTimestampSource, IpcDeadline};
        use grdr_ipc_os::unix_domain::UnixDomainAcceptor;
        use grdr_os_clock::{Clock, SystemClock};
        use grdr_wire::endpoint::{PlatformKind, validate_unix_endpoint_path};
        use grdr_wire::peer_auth::accept;

        struct UnixSocketDirGuard(PathBuf);

        impl Drop for UnixSocketDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let platform = if cfg!(target_os = "macos") {
            PlatformKind::MacOs
        } else {
            PlatformKind::Linux
        };
        let dir_name = format!(".gc-{}-{seq}", std::process::id());
        let (sock_dir, sock_path) = ["XDG_RUNTIME_DIR", "HOME"]
            .into_iter()
            .find_map(|key| {
                let raw = std::env::var_os(key)?;
                if raw.is_empty() {
                    return None;
                }
                let candidate = PathBuf::from(raw);
                if !candidate.is_absolute() {
                    return None;
                }
                let base = fs::canonicalize(&candidate).ok()?;
                grdr_peer_os::fs_open::check_no_ancestor_symlinks(&base).ok()?;
                let dir = base.join(&dir_name);
                let sock = dir.join("l.sock");
                validate_unix_endpoint_path(&sock, platform).ok()?;
                Some((dir, sock))
            })
            .ok_or("missing safe non-/tmp XDG_RUNTIME_DIR or HOME within sun_path limit")?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&sock_dir)?;
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700))?;
        grdr_peer_os::fs_open::check_no_ancestor_symlinks(&sock_dir)?;
        let addr_str = sock_path.to_string_lossy().into_owned();
        let acceptor = UnixDomainAcceptor::bind_with_mode(
            LocalEndpointAddress::UnixSocket { path: sock_path },
            0o600,
        )?;
        let handle = std::thread::spawn(move || -> Result<(), String> {
            let _dir_guard = UnixSocketDirGuard(sock_dir);
            let mut acceptor = acceptor;
            let clock = SystemClock::new();
            for _ in 0..expected_calls {
                let now = clock.now_wall().map_err(|e| e.to_string())?;
                let ts = FixedTimestampSource::new(now);
                let link = acceptor
                    .accept(IpcDeadline::from_millis_capped(3_000, 3_000), &ts)
                    .map_err(|e| e.to_string())?;
                let (uid, _) = grdr_peer_os::unix_peer::current_effective_ids()
                    .ok_or_else(|| "uid unavailable".to_string())?;
                let stamp = grdr_peer_os::unix_peer::UnixConnectStamp {
                    boot_uptime_ms: clock
                        .boot_uptime()
                        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                    wall_unix_us: clock
                        .now_wall()
                        .ok()
                        .and_then(|t| u64::try_from(t.as_microsecond()).ok())
                        .unwrap_or(0),
                };
                let hold =
                    grdr_peer_os::unix_peer::read_unix_socket_peer(link.borrowed_fd(), stamp)
                        .map_err(|e| e.to_string())?;
                let policy = ServerIdentityPolicy {
                    profile: Profile::User,
                    allowed_client_uids: vec![uid, 0],
                    allowed_windows_sids: vec![],
                    minimum_integrity_rid: 0,
                    reject_app_container: false,
                    require_start_time_before_connect: true,
                    require_open_as_self_pipe_check: false,
                    require_kernel_peer_token: true,
                };
                let pending_chan = accept(
                    ProtoIpcStream::new(link),
                    &OsPeerClaims::Unix(hold.claims.clone()),
                    stamp.for_platform(),
                    &policy,
                )
                .map_err(|e| e.to_string())?;
                let (mut chan, _) = pending_chan
                    .first_frame(
                        EndpointServiceKind::Local,
                        "sha256:test",
                        1,
                        HandoverStage::Normal,
                        1_048_576,
                    )
                    .map_err(|e| e.to_string())?;
                let frame = chan.recv_frame().map_err(|e| e.to_string())?;
                let Some(WirePayload::LocalRequest(req)) = frame.payload else {
                    return Err("expected LocalRequest".into());
                };
                let req_id = req.request_id.clone();
                let payload = handle_req(req)?;
                chan.send_frame(WireFrame::with_payload(
                    1,
                    2,
                    WirePayload::LocalResponse(LocalResponseFrame {
                        request_id: req_id,
                        ok: true,
                        error_code: String::new(),
                        message: String::new(),
                        payload,
                        health: None,
                    }),
                ))
                .map_err(|e| e.to_string())?;
            }
            Ok(())
        });
        Ok((addr_str, handle))
    }
}

fn verify_approvals_cli_flow() -> Result<(), Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("grdr-cli-aprv-{}", uuid::Uuid::now_v7().simple()));
    fs::create_dir_all(&dir)?;
    let id = "apr-0196a3bc400070008000000000000002";
    let (endpoint, srv) = spawn_mock_local_approvals_server(6)?;
    let run = |args: &[&str]| -> Result<Output, Box<dyn Error>> {
        Ok(Command::new(grdr_bin())
            .args(args)
            .current_dir(&dir)
            .env("HOME", &dir)
            .env("USERPROFILE", &dir)
            .env("LOCALAPPDATA", &dir)
            .env("GRDR_TEST_CALLER", "person")
            .env("GRDR_LOCAL_ENDPOINT", &endpoint)
            .output()?)
    };

    let list_json = run(&["approvals", "list", "--json"])?;
    check(
        list_json.status.success(),
        &String::from_utf8_lossy(&list_json.stderr),
    )?;
    let list_doc: serde_json::Value = serde_json::from_slice(&list_json.stdout)?;
    check(
        list_doc.get("type").and_then(|v| v.as_str()) == Some("approvals.list")
            && list_doc
                .pointer("/data/0/requested_by")
                .and_then(|v| v.as_str())
                == Some("standard")
            && list_doc
                .pointer("/data/1/requested_by")
                .and_then(|v| v.as_str())
                == Some("contained"),
        "expected approvals.list envelope with requested_by origins",
    )?;

    let list_plain = run(&["approvals", "list", "--plain"])?;
    check(
        list_plain.status.success(),
        &String::from_utf8_lossy(&list_plain.stderr),
    )?;
    let list_text = String::from_utf8_lossy(&list_plain.stdout);
    let list_lines: Vec<&str> = list_text.lines().collect();
    check(
        matches!(
            list_lines.as_slice(),
            [first, second]
                if !first.contains("Sandboxed process")
                    && second.contains("[Sandboxed process]")
        ),
        &format!("unexpected approvals list --plain output: {list_text}"),
    )?;

    let show_plain = run(&["approvals", "show", id, "--plain"])?;
    check(
        show_plain.status.success(),
        &String::from_utf8_lossy(&show_plain.stderr),
    )?;
    let show_text = String::from_utf8_lossy(&show_plain.stdout);
    check(
        show_text.contains(id)
            && show_text.contains("waiting until")
            && show_text.contains("/work/report.txt")
            && show_text.contains("Review reads"),
        &format!("unexpected approvals show --plain output: {show_text}"),
    )?;

    let show_json = run(&["approvals", "show", id, "--json"])?;
    check(
        show_json.status.success(),
        &String::from_utf8_lossy(&show_json.stderr),
    )?;
    let show_doc: serde_json::Value = serde_json::from_slice(&show_json.stdout)?;
    check(
        show_doc.get("type").and_then(|v| v.as_str()) == Some("approvals.show")
            && show_doc
                .pointer("/data/request/id")
                .and_then(|v| v.as_str())
                == Some(id),
        "expected approvals.show data",
    )?;

    let deny_plain = run(&["approvals", "deny", id, "--plain"])?;
    check(
        deny_plain.status.success(),
        &String::from_utf8_lossy(&deny_plain.stderr),
    )?;
    let deny_text = String::from_utf8_lossy(&deny_plain.stdout);
    check(
        deny_text.contains(id) && deny_text.contains("denied"),
        &format!("unexpected approvals deny --plain output: {deny_text}"),
    )?;

    let deny_json = run(&["approvals", "deny", id, "--json"])?;
    check(
        deny_json.status.success(),
        &String::from_utf8_lossy(&deny_json.stderr),
    )?;
    let deny_doc: serde_json::Value = serde_json::from_slice(&deny_json.stdout)?;
    check(
        deny_doc.get("type").and_then(|v| v.as_str()) == Some("approvals.deny"),
        "expected approvals.deny envelope",
    )?;

    let srv_res = srv.join().map_err(|_| "mock approvals server panicked")?;
    srv_res?;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn cli_approvals_ipc_list_show_deny_plain_and_json_work() {
    let res = verify_approvals_cli_flow();
    assert!(res.is_ok(), "approvals cli flow failed: {res:?}");
}

#[test]
fn preflight_rejects_unknown_boot_keys_from_grdr_config() -> Result<(), Box<dyn Error>> {
    let dir = private_test_base_dir().join(format!("grdr-preflight-{}", uuid::Uuid::now_v7()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
    }
    #[cfg(not(unix))]
    grdr_peer_os::fs_open::create_private_dir_all(&dir)?;
    let path = dir.join("server.toml");
    fs::write(&path, "[server.api]\nretention_days = 30\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    let out = cli_command(&dir)
        .args(["server", "preflight", "--json"])
        .env("GRDR_CONFIG", &path)
        .output()?;
    fs::remove_file(path)?;
    fs::remove_dir(dir)?;

    check(
        !out.status.success(),
        "preflight accepted an unknown boot key",
    )?;
    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let boot_check = &report["checks"][0];
    check(
        boot_check["name"] == "boot_configuration"
            && boot_check["code"] == "GRDR-CFG-0031"
            && boot_check["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("retention_days")),
        &format!("expected coded boot validation failure, got {boot_check}"),
    )
}
