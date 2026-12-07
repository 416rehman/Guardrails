// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Phased TUF root ceremony and deployment freshness vouch helpers. Each custodian runs the
//! `contribute` and `sign` phases on its own machine with its own `--key-dir`; `draft` and
//! `combine` handle public material only.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use grdr_crypto::SigningKeypair;
use grdr_update::{
    CeremonyContribution, DraftSignature, FreshnessVouchRequest, RootDraft, RootMetadata,
    SignDraftRequest, SignedMetadata, SnapshotMetadata, TufRootKind, UpdateError, combine_draft,
    contribute, draft_deployment_root, draft_project_root, issue_freshness_vouch, sign_draft,
    verify_root_self,
};
use jiff::Timestamp;
use serde::{Serialize, de::DeserializeOwned};

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_bundle_sign::{
    refuse_shared_key_directory, refuse_shared_key_file_directory,
};
use crate::airgap::airgap_bundle_tuf::{load_deployment_signers, load_existing_private_keypair};
use crate::airgap::airgap_state::validate_safe_path_segment;
use crate::airgap_limits::{airgap_limits, resolve_root_expires_days, resolve_vouch_hours};
use crate::fs_safe::{
    atomic_write_bytes, ensure_safe_dir_all, load_or_create_private_keypair, read_bounded_regular,
};

const SECONDS_PER_DAY: i64 = 86_400;
const SECONDS_PER_HOUR: i64 = 3_600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CeremonyKindCli {
    Project,
    Deployment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CeremonyPhase {
    /// Generate this custodian's key locally and export its public contribution.
    Contribute,
    /// Build the unsigned root draft from every custodian's public contribution.
    Draft,
    /// Sign the draft with this custodian's key and export only the signature.
    Sign,
    /// Verify the threshold over the collected signatures and write the root and transcript.
    Combine,
}

#[derive(Debug, Clone, Args)]
pub struct MirrorVouchArgs {
    #[arg(long)]
    pub deployment_root: PathBuf,
    #[arg(long)]
    pub deployment_key_dir: Option<PathBuf>,
    /// Separate per-custodian deployment key file(s) (required when threshold >= 2).
    #[arg(long = "deployment-key")]
    pub deployment_keys: Vec<PathBuf>,
    #[arg(long)]
    pub deployment_id: String,
    #[arg(long)]
    pub project_root_version: u64,
    #[arg(long)]
    pub project_snapshot: PathBuf,
    /// Hours the statement stays valid; defaults to and is capped by `airgap.*_freshness_vouch_hours`.
    #[arg(long)]
    pub valid_hours: Option<i64>,
    #[arg(long)]
    pub out: PathBuf,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct KeysCeremonyArgs {
    #[arg(long, value_enum)]
    pub phase: CeremonyPhase,
    /// Root kind (`contribute` and `draft`); `sign` and `combine` read it from the draft.
    #[arg(long, value_enum)]
    pub kind: Option<CeremonyKindCli>,
    #[arg(long, default_value = "ceremony-01")]
    pub ceremony_id: String,
    /// Custodian role: a project root key such as `release-signer-root` or `rebuilder-binaries`
    /// (`grdr_update::PROJECT_ROOT_KEYS`), or any name such as `custodian-1` for a deployment root.
    #[arg(long)]
    pub role: Option<String>,
    /// Where this custodian runs (a protected CI environment or a named machine), recorded in the
    /// transcript; `sign` refuses a role that contributed from elsewhere.
    #[arg(long)]
    pub environment: Option<String>,
    /// Private key directory on this machine (`contribute` and `sign`).
    #[arg(long)]
    pub key_dir: Option<PathBuf>,
    /// Public contribution files (`draft`).
    #[arg(long = "contribution")]
    pub contributions: Vec<PathBuf>,
    /// Signature files (`combine`).
    #[arg(long = "signature")]
    pub signatures: Vec<PathBuf>,
    /// Draft root file (`sign` and `combine`).
    #[arg(long)]
    pub draft: Option<PathBuf>,
    #[arg(long, default_value_t = 2)]
    pub threshold: u32,
    /// Root lifetime in days; defaults to `airgap.default_root_expires_days` and is capped by
    /// `airgap.max_root_expires_days`. `sign` checks time, lifetime, and terms against the draft.
    #[arg(long)]
    pub expires_days: Option<i64>,
    /// Additional private keys held by the signer's environment (`ROLE=PATH`, repeatable) so `sign`
    /// checks every contribution of that environment.
    #[arg(long = "env-key")]
    pub env_keys: Vec<String>,
    /// Verified contribution digests from the signer's environment (`ROLE=SHA256`, repeatable).
    #[arg(long = "contribution-digest")]
    pub contribution_digests: Vec<String>,
    /// Output file (`contribute`, `draft`, `sign`).
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Output directory for `1.root.json` and the transcript (`combine`).
    #[arg(long)]
    pub out_dir: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CeremonyOutcome {
    pub phase: CeremonyPhase,
    pub output: String,
    pub key_id: Option<String>,
    pub root_fingerprint: Option<String>,
}

impl CeremonyPhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Contribute => "contribute",
            Self::Draft => "draft",
            Self::Sign => "sign",
            Self::Combine => "combine",
        }
    }
}

impl std::fmt::Display for CeremonyPhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl KeysCeremonyArgs {
    fn required<'a, T>(
        value: &'a Option<T>,
        flag: &str,
        phase: CeremonyPhase,
    ) -> Result<&'a T, AirgapCliError> {
        value.as_ref().ok_or_else(|| {
            AirgapCliError::InvalidInput(format!("ceremony phase `{phase}` requires {flag}"))
        })
    }
}

pub fn run_mirror_vouch(args: &MirrorVouchArgs) -> Result<(), AirgapCliError> {
    let limits = airgap_limits()?;
    let now = Timestamp::now();
    let dep_raw = read_bounded_regular(&args.deployment_root, limits.max_ceremony_json_bytes)
        .map_err(|e| io_err(&args.deployment_root, &e.to_string()))?;
    let dep_root: SignedMetadata<RootMetadata> = serde_json::from_slice(&dep_raw)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid deployment root: {e}")))?;
    verify_root_self(&dep_root, now)?;

    let snap_raw = read_bounded_regular(&args.project_snapshot, limits.max_ceremony_json_bytes)
        .map_err(|e| io_err(&args.project_snapshot, &e.to_string()))?;
    let snap: SignedMetadata<SnapshotMetadata> = serde_json::from_slice(&snap_raw)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid snapshot: {e}")))?;

    let fleet_keys = load_deployment_signers(
        args.deployment_key_dir.as_deref(),
        &args.deployment_keys,
        &dep_root.signed,
    )?;
    let key_refs: Vec<&SigningKeypair> = fleet_keys.iter().collect();
    let valid_hours = resolve_vouch_hours(args.valid_hours)?;
    let expires = Timestamp::from_second(
        now.as_second()
            .saturating_add(valid_hours.saturating_mul(SECONDS_PER_HOUR)),
    )
    .map_err(|e| AirgapCliError::InvalidInput(format!("freshness vouch expiry: {e}")))?;
    let vouch = issue_freshness_vouch(&FreshnessVouchRequest {
        deployment_root: &dep_root.signed,
        fleet_signers: &key_refs,
        deployment_id: &args.deployment_id,
        project_root_version: args.project_root_version,
        project_snapshot: &snap.signed,
        imported_at: now,
        issued_at: now,
        expires,
    })?;
    write_json_pretty(&args.out, &vouch)
}

pub fn run_keys_ceremony(args: &KeysCeremonyArgs) -> Result<CeremonyOutcome, AirgapCliError> {
    match args.phase {
        CeremonyPhase::Contribute => run_contribute(args),
        CeremonyPhase::Draft => run_draft(args),
        CeremonyPhase::Sign => run_sign(args),
        CeremonyPhase::Combine => run_combine(args),
    }
}

fn run_contribute(args: &KeysCeremonyArgs) -> Result<CeremonyOutcome, AirgapCliError> {
    let phase = CeremonyPhase::Contribute;
    let kind = ceremony_root_kind(*KeysCeremonyArgs::required(&args.kind, "--kind", phase)?);
    let role = KeysCeremonyArgs::required(&args.role, "--role", phase)?;
    validate_safe_path_segment(role, "role")?;
    let environment = KeysCeremonyArgs::required(&args.environment, "--environment", phase)?;
    let key_dir = KeysCeremonyArgs::required(&args.key_dir, "--key-dir", phase)?;
    let out = KeysCeremonyArgs::required(&args.out, "--out", phase)?;
    ensure_safe_dir_all(key_dir, true).map_err(|e| io_err(key_dir, &e.to_string()))?;
    refuse_shared_key_directory(key_dir, &format!("{role}.key"))?;
    let keypair = load_or_create_private_keypair(&key_file(key_dir, role))
        .map_err(|e| io_err(key_dir, &e.to_string()))?;
    let contribution = contribute(&args.ceremony_id, kind, role, environment, &keypair)?;
    write_json_pretty(out, &contribution)?;
    Ok(CeremonyOutcome {
        phase,
        output: out.display().to_string(),
        key_id: Some(contribution.key_id),
        root_fingerprint: None,
    })
}

fn run_draft(args: &KeysCeremonyArgs) -> Result<CeremonyOutcome, AirgapCliError> {
    let phase = CeremonyPhase::Draft;
    let kind = *KeysCeremonyArgs::required(&args.kind, "--kind", phase)?;
    let out = KeysCeremonyArgs::required(&args.out, "--out", phase)?;
    let limits = airgap_limits()?;
    let contributions: Vec<CeremonyContribution> = args
        .contributions
        .iter()
        .map(|p| read_json(p, limits.max_ceremony_json_bytes))
        .collect::<Result<_, _>>()?;
    let draft = draft_from_terms(args, kind, &contributions, Timestamp::now())?;
    write_json_pretty(out, &draft)?;
    Ok(CeremonyOutcome {
        phase,
        output: out.display().to_string(),
        key_id: None,
        root_fingerprint: None,
    })
}

/// The root draft these ceremony terms (id, kind, threshold, expiry) make from `contributions`
/// at `created_at`. `draft` builds it; `sign` rebuilds it and signs only an identical draft.
fn draft_from_terms(
    args: &KeysCeremonyArgs,
    kind: CeremonyKindCli,
    contributions: &[CeremonyContribution],
    created_at: Timestamp,
) -> Result<RootDraft, AirgapCliError> {
    let expires = root_expiry(args, created_at)?;
    Ok(match kind {
        CeremonyKindCli::Project => {
            draft_project_root(&args.ceremony_id, contributions, expires, created_at)?
        }
        CeremonyKindCli::Deployment => draft_deployment_root(
            &args.ceremony_id,
            contributions,
            args.threshold,
            expires,
            created_at,
        )?,
    })
}

fn run_sign(args: &KeysCeremonyArgs) -> Result<CeremonyOutcome, AirgapCliError> {
    let phase = CeremonyPhase::Sign;
    let draft_path = KeysCeremonyArgs::required(&args.draft, "--draft", phase)?;
    let role = KeysCeremonyArgs::required(&args.role, "--role", phase)?;
    validate_safe_path_segment(role, "role")?;
    let environment = KeysCeremonyArgs::required(&args.environment, "--environment", phase)?;
    let key_dir = KeysCeremonyArgs::required(&args.key_dir, "--key-dir", phase)?;
    let out = KeysCeremonyArgs::required(&args.out, "--out", phase)?;
    refuse_shared_key_directory(key_dir, &format!("{role}.key"))?;
    let draft: RootDraft = read_json(draft_path, airgap_limits()?.max_ceremony_json_bytes)?;
    let kind = match draft.root.root_kind {
        TufRootKind::Project => CeremonyKindCli::Project,
        TufRootKind::Deployment => CeremonyKindCli::Deployment,
    };
    if args.kind.is_some_and(|k| k != kind) {
        return Err(AirgapCliError::InvalidInput(
            "the draft is a different root kind than --kind".into(),
        ));
    }
    let expires_days = resolve_root_expires_days(args.expires_days)?;
    let expected = draft_from_terms(args, kind, &draft.contributions, draft.created_at)?;
    let keypair = load_existing_private_keypair(&key_file(key_dir, role))?;
    let env_digests = collect_env_digests(args, &draft, role, environment, &keypair)?;
    let signature = sign_draft(&SignDraftRequest {
        draft: &draft,
        expected: &expected,
        role,
        environment,
        keypair: &keypair,
        now: Timestamp::now(),
        expires_days,
        env_contribution_digests: &env_digests,
    })?;
    write_json_pretty(out, &signature)?;
    Ok(CeremonyOutcome {
        phase,
        output: out.display().to_string(),
        key_id: Some(signature.signature.keyid),
        root_fingerprint: None,
    })
}

fn run_combine(args: &KeysCeremonyArgs) -> Result<CeremonyOutcome, AirgapCliError> {
    let phase = CeremonyPhase::Combine;
    let draft_path = KeysCeremonyArgs::required(&args.draft, "--draft", phase)?;
    let out_dir = KeysCeremonyArgs::required(&args.out_dir, "--out-dir", phase)?;
    let max = airgap_limits()?.max_ceremony_json_bytes;
    let draft: RootDraft = read_json(draft_path, max)?;
    let signatures: Vec<DraftSignature> = args
        .signatures
        .iter()
        .map(|p| read_json(p, max))
        .collect::<Result<_, _>>()?;
    let bundle = combine_draft(&draft, &signatures, Timestamp::now())?;
    ensure_safe_dir_all(out_dir, false).map_err(|e| io_err(out_dir, &e.to_string()))?;
    write_json_pretty(&out_dir.join("1.root.json"), &bundle.signed_root)?;
    write_json_pretty(
        &out_dir.join("ceremony-transcript.json"),
        &bundle.transcript,
    )?;
    Ok(CeremonyOutcome {
        phase,
        output: out_dir.display().to_string(),
        key_id: None,
        root_fingerprint: Some(bundle.transcript.root_fingerprint),
    })
}

fn root_expiry(args: &KeysCeremonyArgs, now: Timestamp) -> Result<Timestamp, AirgapCliError> {
    let days = i64::from(resolve_root_expires_days(args.expires_days)?);
    Timestamp::from_second(
        now.as_second()
            .saturating_add(days.saturating_mul(SECONDS_PER_DAY)),
    )
    .map_err(|e| AirgapCliError::InvalidInput(format!("root expiry: {e}")))
}

fn collect_env_digests(
    args: &KeysCeremonyArgs,
    draft: &RootDraft,
    role: &str,
    environment: &str,
    keypair: &SigningKeypair,
) -> Result<BTreeMap<String, String>, AirgapCliError> {
    let own = contribute(
        &draft.ceremony_id,
        draft.root.root_kind,
        role,
        environment,
        keypair,
    )?;
    let mut digests = BTreeMap::from([(role.trim().to_owned(), own.sha256()?)]);
    for entry in &args.env_keys {
        let (env_role, path_str) = parse_role_binding(entry, "--env-key")?;
        validate_safe_path_segment(env_role, "env-key role")?;
        let key_path = Path::new(path_str);
        refuse_shared_key_file_directory(key_path)?;
        let env_kp = load_existing_private_keypair(key_path)?;
        let digest = contribute(
            &draft.ceremony_id,
            draft.root.root_kind,
            env_role,
            environment,
            &env_kp,
        )?
        .sha256()?;
        insert_env_digest(&mut digests, env_role, digest)?;
    }
    for entry in &args.contribution_digests {
        let (digest_role, hex_raw) = parse_role_binding(entry, "--contribution-digest")?;
        let normalized = hex_raw.trim().to_ascii_lowercase();
        if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AirgapCliError::InvalidInput(format!(
                "--contribution-digest `{digest_role}` must be a 64-char SHA-256 hex digest"
            )));
        }
        insert_env_digest(&mut digests, digest_role, normalized)?;
    }
    Ok(digests)
}

fn parse_role_binding<'a>(
    entry: &'a str,
    flag: &str,
) -> Result<(&'a str, &'a str), AirgapCliError> {
    let Some((role, value)) = entry.split_once('=') else {
        return Err(AirgapCliError::InvalidInput(format!(
            "{flag} expects ROLE=VALUE, got `{entry}`"
        )));
    };
    let role = role.trim();
    if role.is_empty() || value.trim().is_empty() {
        return Err(AirgapCliError::InvalidInput(format!(
            "{flag} expects non-empty ROLE=VALUE, got `{entry}`"
        )));
    }
    Ok((role, value))
}

fn insert_env_digest(
    digests: &mut BTreeMap<String, String>,
    role: &str,
    digest: String,
) -> Result<(), AirgapCliError> {
    if let Some(existing) = digests.get(role)
        && *existing != digest
    {
        return Err(AirgapCliError::InvalidInput(format!(
            "conflicting environment contribution digest for `{role}`"
        )));
    }
    digests.insert(role.to_owned(), digest);
    Ok(())
}

const fn ceremony_root_kind(kind: CeremonyKindCli) -> TufRootKind {
    match kind {
        CeremonyKindCli::Project => TufRootKind::Project,
        CeremonyKindCli::Deployment => TufRootKind::Deployment,
    }
}

fn key_file(key_dir: &Path, role: &str) -> PathBuf {
    key_dir.join(format!("{role}.key"))
}

fn read_json<T: DeserializeOwned>(path: &Path, max_bytes: u64) -> Result<T, AirgapCliError> {
    let raw = read_bounded_regular(path, max_bytes).map_err(|e| io_err(path, &e.to_string()))?;
    serde_json::from_slice(&raw).map_err(|e| {
        UpdateError::MalformedMetadata(format!("invalid `{}`: {e}", path.display())).into()
    })
}

fn write_json_pretty<T: Serialize>(path: &Path, val: &T) -> Result<(), AirgapCliError> {
    let bytes =
        serde_json::to_vec_pretty(val).map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    atomic_write_bytes(path, &bytes, false).map_err(|e| io_err(path, &e.to_string()))
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}
