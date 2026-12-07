// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Phased TUF root ceremony and deployment freshness vouch helpers. For a deployment root the
//! server first runs `place`, which creates the online keys in its Keys back end. Each custodian
//! runs the `contribute` and `sign` phases on its own machine with its own `--key-dir`; `draft`
//! and `combine` handle public material only.

use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use grdr_crypto::SigningKeypair;
use grdr_update::{
    CeremonyContribution, DraftSignature, FreshnessVouchRequest, OnlineKeyContribution, RootDraft,
    RootMetadata, SignedMetadata, SnapshotMetadata, TufRootKind, UpdateError, combine_draft,
    contribute, draft_deployment_root, draft_project_root, issue_freshness_vouch, sign_draft,
    verify_root_self,
};
use jiff::Timestamp;
use serde::{Serialize, de::DeserializeOwned};

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_bundle_sign::refuse_shared_key_directory;
use crate::airgap::airgap_state::validate_safe_path_segment;
use crate::airgap::server_keys::{KeyStore, KeysBackendArgs, check_ceremony_id, refused};
use crate::airgap::server_keys_cli::{FleetSource, OnlineKeySummary, OnlineKeysFile};
use crate::airgap_limits::{airgap_limits, resolve_vouch_hours};
use crate::fs_safe::{
    atomic_write_bytes, ensure_safe_dir_all, is_regular_file_nofollow,
    load_or_create_private_keypair, path_exists_nofollow, read_bounded_regular,
    reject_symlinks_on_existing_prefixes,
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
    /// Root lifetime in days; defaults to `airgap.default_root_expires_days`. `sign` refuses a draft
    /// whose lifetime, ceremony id or threshold differs from its own terms.
    #[arg(long)]
    pub expires_days: Option<i64>,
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
    write_json_pretty(out, &contribution)?;
    Ok(CeremonyOutcome {
        phase,
        output: out.display().to_string(),
        key_id: Some(contribution.key_id),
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
    let online = agreed_online_keys(args, kind, &draft)?;
    let keys = online.as_ref().map_or(&[][..], |f| f.keys.as_slice());
    let expected = draft_from_terms(args, kind, &draft.contributions, keys, draft.created_at)?;
    let keypair =
        crate::airgap::airgap_bundle_tuf::load_existing_private_keypair(&key_file(key_dir, role))?;
    let signature = sign_draft(&draft, &expected, role, environment, &keypair)?;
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
        root_fingerprint: Some(bundle.transcript.root_fingerprint),
        online_keys: Vec::new(),
        online_keys_sha256: None,
    })
}

fn root_expiry(args: &KeysCeremonyArgs, now: Timestamp) -> Result<Timestamp, AirgapCliError> {
    let days = match args.expires_days {
        Some(days) => days,
        None => i64::from(airgap_limits()?.default_root_expires_days),
    };
    Timestamp::from_second(
        now.as_second()
            .saturating_add(days.max(1).saturating_mul(SECONDS_PER_DAY)),
    )
    .map_err(|e| AirgapCliError::InvalidInput(format!("root expiry: {e}")))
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
