// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Phased TUF root ceremony and deployment freshness vouch helpers. For a deployment root the
//! server first runs `place`, which creates the online keys in its Keys back end. Each custodian
//! runs the `contribute` and `sign` phases on its own machine with its own `--key-dir`; `draft`
//! and `combine` handle public material only.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use grdr_crypto::SigningKeypair;
use grdr_update::{
    CeremonyContribution, DraftSignature, FreshnessVouchRequest, OnlineKeyContribution, RootDraft,
    RootMetadata, SignDraftRequest, SignedMetadata, SnapshotMetadata, TufRootKind, UpdateError,
    combine_draft, contribute, draft_deployment_root, draft_project_root, issue_freshness_vouch,
    sign_draft, verify_root_self,
};
use jiff::Timestamp;
use serde::{Serialize, de::DeserializeOwned};

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_bundle_sign::{
    refuse_shared_key_directory, refuse_shared_key_file_directory,
};
use crate::airgap::airgap_bundle_tuf::load_existing_private_keypair;
use crate::airgap::airgap_state::validate_safe_path_segment;
use crate::airgap::server_keys::{KeyStore, KeysBackendArgs, check_ceremony_id, refused};
use crate::airgap::server_keys_cli::{FleetSource, OnlineKeySummary, OnlineKeysFile};
use crate::airgap_limits::{airgap_limits, resolve_root_expires_days, resolve_vouch_hours};
use crate::fs_safe::{
    atomic_write_bytes, ensure_safe_dir_all, is_regular_file_nofollow,
    load_or_create_private_keypair, path_exists_nofollow, read_bounded_regular,
    reject_symlinks_on_existing_prefixes,
};

const SECONDS_PER_DAY: i64 = 86_400;
const SECONDS_PER_HOUR: i64 = 3_600;
const SHA256_HEX_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CeremonyKindCli {
    Project,
    Deployment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CeremonyPhase {
    /// Create the fleet and online deployment keys in the server's Keys back end and export
    /// their public keys (deployment roots, run on the server).
    Place,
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
    /// Sign with the fleet key the server holds in its Keys back end.
    #[command(flatten)]
    pub keys: KeysBackendArgs,
    #[arg(long, conflicts_with_all = ["data_dir", "object_store_dir", "keys_config"])]
    pub deployment_key_dir: Option<PathBuf>,
    /// Separate per-custodian deployment key file(s) (required when threshold >= 2).
    #[arg(long = "deployment-key", conflicts_with_all = ["data_dir", "object_store_dir", "keys_config"])]
    pub deployment_keys: Vec<PathBuf>,
    /// The deployment the statement is for; read from the server's state when --data-dir,
    /// --object-store-dir with --profile, or --keys-config names it.
    #[arg(long)]
    pub deployment_id: Option<String>,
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
    /// Root kind (`contribute`, `draft`, and `sign`); `combine` reads it from the draft.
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
    /// Public online keys from `place` (deployment `draft`, and `sign`, which refuses a draft
    /// that certifies other online keys).
    #[arg(long)]
    pub online_keys: Option<PathBuf>,
    /// Deployment id for `place` when the server has none yet; a new one is made otherwise.
    #[arg(long)]
    pub deployment_id: Option<String>,
    #[command(flatten)]
    pub keys: KeysBackendArgs,
    /// Signature threshold for deployment roots (default 1 of 2; pass 2 for 2 of 3).
    #[arg(long, default_value_t = 1)]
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
    /// Output file (`place`, `contribute`, `draft`, `sign`).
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
    pub contribution_sha256: Option<String>,
    pub root_fingerprint: Option<String>,
    /// The online keys placed, or certified by the draft (`place`, `draft`, `sign`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub online_keys: Vec<OnlineKeySummary>,
    /// SHA-256 of the online key export, for custodians to compare out of band.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub online_keys_sha256: Option<String>,
}

struct PreparedMirrorVouch {
    dep_root: SignedMetadata<RootMetadata>,
    snap: SignedMetadata<SnapshotMetadata>,
    valid_hours: i64,
}

impl CeremonyPhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Place => "place",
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
    let has_files = args.deployment_key_dir.is_some() || !args.deployment_keys.is_empty();
    if args.keys.is_set() && has_files {
        return Err(refused(
            "sign with the server's fleet key or with key files, not both".into(),
        ));
    }
    if !args.keys.is_set() && !has_files {
        return Err(AirgapCliError::InvalidInput(
            "pass server storage flags (--data-dir, or --profile with --object-store-dir, and optional --keys-config) for the server's fleet key, or --deployment-key"
                .into(),
        ));
    }
    let now = Timestamp::now();
    let prepared = prepare_mirror_vouch_inputs(args, now)?;
    let store = if args.keys.is_set() {
        Some(args.keys.open_for_signing()?)
    } else {
        None
    };
    finish_mirror_vouch(args, store.as_ref(), &prepared, now)
}

/// `mirror vouch` with the server's Keys back end already opened, when the flags name one.
#[cfg(test)]
pub fn run_mirror_vouch_with(
    args: &MirrorVouchArgs,
    store: Option<&KeyStore>,
) -> Result<(), AirgapCliError> {
    let now = Timestamp::now();
    let prepared = prepare_mirror_vouch_inputs(args, now)?;
    finish_mirror_vouch(args, store, &prepared, now)
}

fn prepare_mirror_vouch_inputs(
    args: &MirrorVouchArgs,
    now: Timestamp,
) -> Result<PreparedMirrorVouch, AirgapCliError> {
    let limits = airgap_limits()?;
    let dep_raw = read_bounded_regular(&args.deployment_root, limits.max_ceremony_json_bytes)
        .map_err(|e| io_err(&args.deployment_root, &e.to_string()))?;
    let dep_root: SignedMetadata<RootMetadata> = serde_json::from_slice(&dep_raw)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid deployment root: {e}")))?;
    verify_root_self(&dep_root, now)?;

    let snap_raw = read_bounded_regular(&args.project_snapshot, limits.max_ceremony_json_bytes)
        .map_err(|e| io_err(&args.project_snapshot, &e.to_string()))?;
    let snap: SignedMetadata<SnapshotMetadata> = serde_json::from_slice(&snap_raw)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid snapshot: {e}")))?;
    let valid_hours = resolve_vouch_hours(args.valid_hours)?;
    Ok(PreparedMirrorVouch {
        dep_root,
        snap,
        valid_hours,
    })
}

fn finish_mirror_vouch(
    args: &MirrorVouchArgs,
    store: Option<&KeyStore>,
    prepared: &PreparedMirrorVouch,
    now: Timestamp,
) -> Result<(), AirgapCliError> {
    let source = FleetSource::select(
        store,
        args.deployment_key_dir.as_deref(),
        &args.deployment_keys,
        args.deployment_id.as_deref(),
    )?
    .ok_or_else(|| {
        AirgapCliError::InvalidInput(
            "pass server storage flags (--data-dir, or --profile with --object-store-dir, and optional --keys-config) for the server's fleet key, or --deployment-key"
                .into(),
        )
    })?;
    let (deployment_id, signers) = source.signers(&prepared.dep_root.signed)?;
    let key_refs: Vec<&SigningKeypair> = signers.iter().collect();
    let expires = Timestamp::from_second(
        now.as_second()
            .saturating_add(prepared.valid_hours.saturating_mul(SECONDS_PER_HOUR)),
    )
    .map_err(|e| AirgapCliError::InvalidInput(format!("freshness vouch expiry: {e}")))?;
    let vouch = issue_freshness_vouch(&FreshnessVouchRequest {
        deployment_root: &prepared.dep_root.signed,
        fleet_signers: &key_refs,
        deployment_id: &deployment_id,
        project_root_version: args.project_root_version,
        project_snapshot: &prepared.snap.signed,
        imported_at: now,
        issued_at: now,
        expires,
    })?;
    write_json_pretty(&args.out, &vouch)
}

pub fn run_keys_ceremony(args: &KeysCeremonyArgs) -> Result<CeremonyOutcome, AirgapCliError> {
    match args.phase {
        CeremonyPhase::Place => {
            let _ = validate_place_args(args)?;
            let store = args
                .keys
                .open_for_place(&args.ceremony_id, args.deployment_id.as_deref())?;
            run_place(args, &store)
        }
        CeremonyPhase::Contribute => run_contribute(args),
        CeremonyPhase::Draft => run_draft(args),
        CeremonyPhase::Sign => run_sign(args),
        CeremonyPhase::Combine => run_combine(args),
    }
}

fn validate_place_args(args: &KeysCeremonyArgs) -> Result<&PathBuf, AirgapCliError> {
    let phase = CeremonyPhase::Place;
    if args.kind.is_some_and(|k| k != CeremonyKindCli::Deployment) {
        return Err(AirgapCliError::InvalidInput(
            "online keys belong to a deployment root; drop --kind or pass --kind deployment".into(),
        ));
    }
    check_ceremony_id(&args.ceremony_id)?;
    if let Some(id) = &args.deployment_id {
        grdr_update::validate_deployment_id(id)?;
    }
    let out = KeysCeremonyArgs::required(&args.out, "--out", phase)?;
    if out.as_os_str().is_empty() {
        return Err(AirgapCliError::InvalidInput(
            "`--out` cannot be empty".into(),
        ));
    }
    reject_symlinks_on_existing_prefixes(out).map_err(|e| io_err(out, &e.to_string()))?;
    if path_exists_nofollow(out).map_err(|e| io_err(out, &e.to_string()))?
        && !is_regular_file_nofollow(out).map_err(|e| io_err(out, &e.to_string()))?
    {
        return Err(io_err(out, "output path must be a regular file"));
    }
    Ok(out)
}

/// `place` against an opened Keys back end.
pub fn run_place(
    args: &KeysCeremonyArgs,
    store: &KeyStore,
) -> Result<CeremonyOutcome, AirgapCliError> {
    let phase = CeremonyPhase::Place;
    let out = validate_place_args(args)?;
    let placed = store.place(&args.ceremony_id, args.deployment_id.as_deref())?;
    let export = OnlineKeysFile::write(out, placed.keys)?;
    online_outcome(phase, out, None, Some(&export))
}

fn run_contribute(args: &KeysCeremonyArgs) -> Result<CeremonyOutcome, AirgapCliError> {
    let phase = CeremonyPhase::Contribute;
    check_ceremony_id(&args.ceremony_id)?;
    let kind = ceremony_root_kind(*KeysCeremonyArgs::required(&args.kind, "--kind", phase)?);
    let role = KeysCeremonyArgs::required(&args.role, "--role", phase)?;
    validate_safe_path_segment(role, "role")?;
    let environment = KeysCeremonyArgs::required(&args.environment, "--environment", phase)?;
    if environment.trim().is_empty() {
        return Err(AirgapCliError::InvalidInput(
            "`--environment` cannot be empty".into(),
        ));
    }
    let key_dir = KeysCeremonyArgs::required(&args.key_dir, "--key-dir", phase)?;
    let out = KeysCeremonyArgs::required(&args.out, "--out", phase)?;
    ensure_safe_dir_all(key_dir, true).map_err(|e| io_err(key_dir, &e.to_string()))?;
    refuse_shared_key_directory(key_dir, &format!("{role}.key"))?;
    let keypair = load_or_create_private_keypair(&key_file(key_dir, role))
        .map_err(|e| io_err(key_dir, &e.to_string()))?;
    let contribution = contribute(&args.ceremony_id, kind, role, environment, &keypair)?;
    let contribution_sha256 = contribution.sha256()?;
    write_json_pretty(out, &contribution)?;
    Ok(CeremonyOutcome {
        phase,
        output: out.display().to_string(),
        key_id: Some(contribution.key_id),
        contribution_sha256: Some(contribution_sha256),
        root_fingerprint: None,
        online_keys: Vec::new(),
        online_keys_sha256: None,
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
    let online = match &args.online_keys {
        Some(path) if kind == CeremonyKindCli::Deployment => Some(OnlineKeysFile::read(path)?),
        Some(_) => {
            return Err(AirgapCliError::InvalidInput(
                "--online-keys applies to a deployment root only".into(),
            ));
        }
        None => None,
    };
    let keys = online.as_ref().map_or(&[][..], |f| f.keys.as_slice());
    let draft = draft_from_terms(args, kind, &contributions, keys, Timestamp::now())?;
    write_json_pretty(out, &draft)?;
    online_outcome(phase, out, None, online.as_ref())
}

/// The root draft these ceremony terms (id, kind, threshold, expiry) make from `contributions`
/// at `created_at`. `draft` builds it; `sign` rebuilds it and signs only an identical draft.
fn draft_from_terms(
    args: &KeysCeremonyArgs,
    kind: CeremonyKindCli,
    contributions: &[CeremonyContribution],
    online_keys: &[OnlineKeyContribution],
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
            online_keys,
            args.threshold,
            expires,
            created_at,
        )?,
    })
}

fn run_sign(args: &KeysCeremonyArgs) -> Result<CeremonyOutcome, AirgapCliError> {
    let phase = CeremonyPhase::Sign;
    let kind = *KeysCeremonyArgs::required(&args.kind, "--kind", phase)?;
    let root_kind = ceremony_root_kind(kind);
    let draft_path = KeysCeremonyArgs::required(&args.draft, "--draft", phase)?;
    let role = KeysCeremonyArgs::required(&args.role, "--role", phase)?;
    validate_safe_path_segment(role, "role")?;
    let environment = KeysCeremonyArgs::required(&args.environment, "--environment", phase)?;
    let key_dir = KeysCeremonyArgs::required(&args.key_dir, "--key-dir", phase)?;
    let out = KeysCeremonyArgs::required(&args.out, "--out", phase)?;
    refuse_shared_key_directory(key_dir, &format!("{role}.key"))?;
    let draft: RootDraft = read_json(draft_path, airgap_limits()?.max_ceremony_json_bytes)?;
    if draft.root.root_kind != root_kind {
        return Err(AirgapCliError::InvalidInput(
            "the draft is a different root kind than --kind".into(),
        ));
    }
    let online = agreed_online_keys(args, kind, &draft)?;
    let keys = online.as_ref().map_or(&[][..], |f| f.keys.as_slice());
    let expires_days = resolve_root_expires_days(args.expires_days)?;
    let expected = draft_from_terms(args, kind, &draft.contributions, keys, draft.created_at)?;
    let keypair = load_existing_private_keypair(&key_file(key_dir, role))?;
    let env_digests = collect_env_digests(args, root_kind, role, environment, &keypair)?;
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
    online_outcome(phase, out, Some(signature.signature.keyid), online.as_ref())
}

fn online_outcome(
    phase: CeremonyPhase,
    out: &Path,
    key_id: Option<String>,
    online: Option<&OnlineKeysFile>,
) -> Result<CeremonyOutcome, AirgapCliError> {
    Ok(CeremonyOutcome {
        phase,
        output: out.display().to_string(),
        key_id,
        contribution_sha256: None,
        root_fingerprint: None,
        online_keys: online
            .map(OnlineKeysFile::summary)
            .transpose()?
            .unwrap_or_default(),
        online_keys_sha256: online.map(|f| f.sha256.clone()),
    })
}

/// The online keys this custodian agrees to certify: the `place` output it was given, which
/// must be what the draft names. Project roots and offline deployment drafts accept none.
fn agreed_online_keys(
    args: &KeysCeremonyArgs,
    kind: CeremonyKindCli,
    draft: &RootDraft,
) -> Result<Option<OnlineKeysFile>, AirgapCliError> {
    if kind == CeremonyKindCli::Project {
        if args.online_keys.is_some() {
            return Err(AirgapCliError::InvalidInput(
                "--online-keys applies to a deployment root only".into(),
            ));
        }
        if !draft.online_keys.is_empty() {
            return Err(UpdateError::UnauthorizedRoot(
                "project root draft cannot certify online keys".into(),
            )
            .into());
        }
        return Ok(None);
    }
    match &args.online_keys {
        Some(path) => OnlineKeysFile::read(path).map(Some),
        None if draft.online_keys.is_empty() => Ok(None),
        None => Err(AirgapCliError::OnlineKeys(
            "the draft certifies online keys; pass the --online-keys file the server exported"
                .into(),
        )),
    }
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
        contribution_sha256: None,
        root_fingerprint: Some(bundle.transcript.root_fingerprint),
        online_keys: Vec::new(),
        online_keys_sha256: None,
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
    root_kind: TufRootKind,
    role: &str,
    environment: &str,
    keypair: &SigningKeypair,
) -> Result<BTreeMap<String, String>, AirgapCliError> {
    let own = contribute(&args.ceremony_id, root_kind, role, environment, keypair)?;
    let mut digests = BTreeMap::from([(role.trim().to_owned(), own.sha256()?)]);
    for entry in &args.env_keys {
        let (env_role, path_str) = parse_role_binding(entry, "--env-key")?;
        validate_safe_path_segment(env_role, "env-key role")?;
        let key_path = Path::new(path_str);
        refuse_shared_key_file_directory(key_path)?;
        let env_kp = load_existing_private_keypair(key_path)?;
        let digest =
            contribute(&args.ceremony_id, root_kind, env_role, environment, &env_kp)?.sha256()?;
        insert_env_digest(&mut digests, env_role, digest)?;
    }
    for entry in &args.contribution_digests {
        let (digest_role, hex_raw) = parse_role_binding(entry, "--contribution-digest")?;
        validate_safe_path_segment(digest_role, "contribution-digest role")?;
        let normalized = hex_raw.trim().to_ascii_lowercase();
        if normalized.len() != SHA256_HEX_LEN || !normalized.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(AirgapCliError::InvalidInput(format!(
                "--contribution-digest `{digest_role}` must be a {SHA256_HEX_LEN}-char SHA-256 hex digest"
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
        denied: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_safe::private_test_base_dir;
    use grdr_update::{PROJECT_ROOT_KEYS, ProjectCustodian};
    use std::error::Error;

    fn base_ceremony_args(phase: CeremonyPhase, kind: Option<CeremonyKindCli>) -> KeysCeremonyArgs {
        KeysCeremonyArgs {
            phase,
            kind,
            ceremony_id: "ceremony-unit".into(),
            role: None,
            environment: None,
            key_dir: None,
            contributions: Vec::new(),
            signatures: Vec::new(),
            draft: None,
            online_keys: None,
            deployment_id: None,
            keys: KeysBackendArgs::default(),
            threshold: 2,
            expires_days: Some(90),
            env_keys: Vec::new(),
            contribution_digests: Vec::new(),
            out: None,
            out_dir: None,
            json: false,
        }
    }

    fn check(cond: bool, msg: &str) -> Result<(), Box<dyn Error>> {
        if !cond {
            return Err(msg.into());
        }
        Ok(())
    }

    fn setup_project_draft(
        base: &Path,
        ceremony_id: &str,
    ) -> Result<(PathBuf, BTreeMap<String, String>), Box<dyn Error>> {
        let max_bytes = airgap_limits()?.max_ceremony_json_bytes;
        let mut contrib_paths = Vec::new();
        let mut digests = BTreeMap::new();
        for key in PROJECT_ROOT_KEYS {
            let env = match key.custodian {
                ProjectCustodian::ReleaseSigner => "release-signer",
                ProjectCustodian::Rebuilder => "rebuilder",
            };
            let out = base.join(format!("contrib/{}.json", key.role));
            let mut args =
                base_ceremony_args(CeremonyPhase::Contribute, Some(CeremonyKindCli::Project));
            args.ceremony_id = ceremony_id.into();
            args.role = Some(key.role.into());
            args.environment = Some(env.into());
            args.key_dir = Some(base.join(format!("keys/{env}/{}", key.role)));
            args.out = Some(out.clone());
            let outcome = run_keys_ceremony(&args)?;
            let emitted = outcome
                .contribution_sha256
                .ok_or("contribute must emit contribution_sha256")?;
            let parsed: CeremonyContribution = read_json(&out, max_bytes)?;
            check(
                emitted == parsed.sha256()?,
                "contribute sha256 must match canonical contribution digest",
            )?;
            digests.insert(key.role.to_owned(), emitted);
            contrib_paths.push(out);
        }
        let draft_path = base.join("root.draft.json");
        let mut draft_args =
            base_ceremony_args(CeremonyPhase::Draft, Some(CeremonyKindCli::Project));
        draft_args.ceremony_id = ceremony_id.into();
        draft_args.contributions = contrib_paths;
        draft_args.out = Some(draft_path.clone());
        run_keys_ceremony(&draft_args)?;
        Ok((draft_path, digests))
    }

    fn signer_digest_bindings(
        digests: &BTreeMap<String, String>,
        uppercase: bool,
    ) -> Result<Vec<String>, Box<dyn Error>> {
        PROJECT_ROOT_KEYS
            .iter()
            .filter(|k| {
                k.custodian == ProjectCustodian::ReleaseSigner && k.role != "release-signer-root"
            })
            .map(|k| {
                let raw = digests
                    .get(k.role)
                    .ok_or_else(|| format!("missing digest for {}", k.role))?;
                let val = if uppercase {
                    raw.to_ascii_uppercase()
                } else {
                    raw.clone()
                };
                Ok(format!("{}={val}", k.role))
            })
            .collect()
    }

    fn verify_contribute_and_digest_sign() -> Result<(), Box<dyn Error>> {
        let base = private_test_base_dir()
            .join(format!("grdr-cer-unit-{}", uuid::Uuid::now_v7().simple()));
        let (draft_path, digests) = setup_project_draft(&base, "ceremony-unit")?;

        let mut sign_args = base_ceremony_args(CeremonyPhase::Sign, Some(CeremonyKindCli::Project));
        sign_args.ceremony_id = "ceremony-unit".into();
        sign_args.role = Some("release-signer-root".into());
        sign_args.environment = Some("release-signer".into());
        sign_args.key_dir = Some(base.join("keys/release-signer/release-signer-root"));
        sign_args.draft = Some(draft_path);
        sign_args.out = Some(base.join("sig-digest.json"));
        sign_args.contribution_digests = signer_digest_bindings(&digests, true)?;

        let outcome = run_keys_ceremony(&sign_args)?;
        check(outcome.phase == CeremonyPhase::Sign, "expected sign phase")?;
        check(
            outcome.contribution_sha256.is_none(),
            "sign outcome must not carry contribution_sha256",
        )?;

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    fn verify_sign_kind_and_digest_refusals() -> Result<(), Box<dyn Error>> {
        let base =
            private_test_base_dir().join(format!("grdr-cer-neg-{}", uuid::Uuid::now_v7().simple()));
        let (project_draft, digests) = setup_project_draft(&base, "ceremony-unit")?;

        let dep_contrib = base.join("dep/c1.json");
        let mut c_args =
            base_ceremony_args(CeremonyPhase::Contribute, Some(CeremonyKindCli::Deployment));
        c_args.ceremony_id = "dep-unit".into();
        c_args.role = Some("c1".into());
        c_args.environment = Some("env-dep".into());
        c_args.key_dir = Some(base.join("dep/keys/c1"));
        c_args.out = Some(dep_contrib.clone());
        run_keys_ceremony(&c_args)?;

        let dep_draft = base.join("dep/root.draft.json");
        let mut d_args =
            base_ceremony_args(CeremonyPhase::Draft, Some(CeremonyKindCli::Deployment));
        d_args.ceremony_id = "dep-unit".into();
        d_args.threshold = 1;
        d_args.contributions = vec![dep_contrib];
        d_args.out = Some(dep_draft.clone());
        run_keys_ceremony(&d_args)?;

        let valid_digests = signer_digest_bindings(&digests, false)?;
        let replace_targets_digest = |replacement: &str| -> Vec<String> {
            valid_digests
                .iter()
                .map(|entry| {
                    if entry.starts_with("release-signer-targets=") {
                        format!("release-signer-targets={replacement}")
                    } else {
                        entry.clone()
                    }
                })
                .collect()
        };

        let mut base_sign = base_ceremony_args(CeremonyPhase::Sign, Some(CeremonyKindCli::Project));
        base_sign.ceremony_id = "ceremony-unit".into();
        base_sign.role = Some("release-signer-root".into());
        base_sign.environment = Some("release-signer".into());
        base_sign.key_dir = Some(base.join("keys/release-signer/release-signer-root"));
        base_sign.draft = Some(project_draft);
        base_sign.out = Some(base.join("sig-bad.json"));

        let mut missing_kind = base_sign.clone();
        missing_kind.kind = None;
        missing_kind.contribution_digests = valid_digests.clone();
        check(
            run_keys_ceremony(&missing_kind).is_err(),
            "missing --kind must fail",
        )?;

        let mut wrong_kind = base_sign.clone();
        wrong_kind.kind = Some(CeremonyKindCli::Deployment);
        wrong_kind.contribution_digests = valid_digests.clone();
        check(
            run_keys_ceremony(&wrong_kind).is_err(),
            "mismatched --kind must fail",
        )?;

        let mut dep_as_project = base_sign.clone();
        dep_as_project.ceremony_id = "dep-unit".into();
        dep_as_project.role = Some("c1".into());
        dep_as_project.environment = Some("env-dep".into());
        dep_as_project.key_dir = Some(base.join("dep/keys/c1"));
        dep_as_project.draft = Some(dep_draft);
        check(
            run_keys_ceremony(&dep_as_project).is_err(),
            "deployment draft with --kind project must fail",
        )?;

        let mut wrong_id = base_sign.clone();
        wrong_id.ceremony_id = "other-ceremony".into();
        wrong_id.contribution_digests = valid_digests.clone();
        check(
            run_keys_ceremony(&wrong_id).is_err(),
            "mismatched --ceremony-id must fail",
        )?;

        let zeros = "0".repeat(SHA256_HEX_LEN);
        for bad in [
            "missing-equals".to_owned(),
            format!("={zeros}"),
            "release-signer-targets=   ".to_owned(),
            format!("../evil={zeros}"),
            "release-signer-targets=abcd".to_owned(),
            format!("release-signer-targets={}g", "a".repeat(SHA256_HEX_LEN - 1)),
        ] {
            let mut malformed = base_sign.clone();
            malformed.contribution_digests = vec![bad.clone()];
            check(
                run_keys_ceremony(&malformed).is_err(),
                &format!("malformed digest `{bad}` must fail"),
            )?;
        }

        let mut conflict_env_key = base_sign.clone();
        conflict_env_key.env_keys = vec![format!(
            "release-signer-targets={}",
            base.join("keys/release-signer/release-signer-targets/release-signer-targets.key")
                .display()
        )];
        conflict_env_key.contribution_digests = replace_targets_digest(&zeros);
        check(
            run_keys_ceremony(&conflict_env_key).is_err(),
            "conflicting --env-key and --contribution-digest must fail",
        )?;

        let mut conflict_own = base_sign.clone();
        conflict_own.contribution_digests = valid_digests.clone();
        conflict_own
            .contribution_digests
            .push(format!("release-signer-root={zeros}"));
        check(
            run_keys_ceremony(&conflict_own).is_err(),
            "conflicting digest for own role must fail",
        )?;

        let mut conflict_dup = base_sign.clone();
        conflict_dup.contribution_digests = valid_digests.clone();
        conflict_dup.contribution_digests.push(format!(
            "release-signer-targets={}",
            "f".repeat(SHA256_HEX_LEN)
        ));
        check(
            run_keys_ceremony(&conflict_dup).is_err(),
            "conflicting duplicate --contribution-digest must fail",
        )?;

        let mut wrong_digest = base_sign;
        wrong_digest.contribution_digests = replace_targets_digest(&zeros);
        check(
            run_keys_ceremony(&wrong_digest).is_err(),
            "wrong --contribution-digest must fail",
        )?;

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn contribute_emits_canonical_sha256_and_sign_accepts_contribution_digest() {
        let res = verify_contribute_and_digest_sign();
        assert!(res.is_ok(), "{res:?}");
    }

    #[test]
    fn sign_requires_kind_and_rejects_malformed_or_conflicting_digests() {
        let res = verify_sign_kind_and_digest_refusals();
        assert!(res.is_ok(), "{res:?}");
    }
}
