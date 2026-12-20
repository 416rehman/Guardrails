// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use grdr_crypto::SigningKeypair;
use grdr_ports::KeyBackendKind;
use grdr_update::{
    CeremonyContribution, DEPLOYMENT_ONLINE_ROLES, FreshnessVouchRequest, KeyCustody,
    OnlineKeyContribution, RootDraft, SignDraftRequest, SignatureAlgorithm, SnapshotMetadata,
    TufRole, TufRootKind, UpdateError, combine_draft, contribute, contribute_with_custody,
    draft_deployment_root, draft_project_root, issue_freshness_vouch, sign_draft, tuf_role_name,
};
use jiff::Timestamp;

const CEREMONY: &str = "dep-ceremony";
const DEPLOYMENT: &str = "dep-1";

fn now() -> Timestamp {
    Timestamp::from_second(1_800_000_000).unwrap()
}

fn later(days: i64) -> Timestamp {
    Timestamp::from_second(now().as_second() + days * 86_400).unwrap()
}

struct Fixture {
    custodians: Vec<SigningKeypair>,
    contributions: Vec<CeremonyContribution>,
    online: BTreeMap<TufRole, SigningKeypair>,
    online_keys: Vec<OnlineKeyContribution>,
}

fn online_key(role: TufRole, kp: &SigningKeypair) -> OnlineKeyContribution {
    OnlineKeyContribution {
        ceremony_id: CEREMONY.into(),
        deployment_id: DEPLOYMENT.into(),
        role,
        custody: KeyCustody::Keys(KeyBackendKind::Local),
        key_id: kp.key_id().into(),
        public_key_b64: kp.public_key_b64(),
        algorithm: SignatureAlgorithm::Ed25519,
    }
}

fn fixture() -> Fixture {
    fixture_with_first_custody(KeyCustody::File)
}

/// The first custodian holds its key as `first_custody`; the second holds a key file.
fn fixture_with_first_custody(first_custody: KeyCustody) -> Fixture {
    let custodians: Vec<_> = (0..2)
        .map(|_| SigningKeypair::generate().unwrap())
        .collect();
    let contributions = custodians
        .iter()
        .enumerate()
        .map(|(i, kp)| {
            let custody = if i == 0 {
                first_custody
            } else {
                KeyCustody::File
            };
            contribute_with_custody(
                CEREMONY,
                TufRootKind::Deployment,
                &format!("custodian-{i}"),
                &format!("site-{i}"),
                kp,
                custody,
            )
            .unwrap()
        })
        .collect();
    let online: BTreeMap<_, _> = DEPLOYMENT_ONLINE_ROLES
        .iter()
        .map(|r| (*r, SigningKeypair::generate().unwrap()))
        .collect();
    let online_keys = online.iter().map(|(r, kp)| online_key(*r, kp)).collect();
    Fixture {
        custodians,
        contributions,
        online,
        online_keys,
    }
}

fn draft(f: &Fixture, online: &[OnlineKeyContribution]) -> Result<RootDraft, UpdateError> {
    draft_deployment_root(CEREMONY, &f.contributions, online, 1, later(365), now())
}

fn sign_custodian(
    draft: &RootDraft,
    expected: &RootDraft,
    f: &Fixture,
    idx: usize,
) -> Result<grdr_update::DraftSignature, UpdateError> {
    sign_custodian_holding(draft, expected, f, idx, KeyCustody::File)
}

fn sign_custodian_holding(
    draft: &RootDraft,
    expected: &RootDraft,
    f: &Fixture,
    idx: usize,
    custody: KeyCustody,
) -> Result<grdr_update::DraftSignature, UpdateError> {
    let role = format!("custodian-{idx}");
    let env = format!("site-{idx}");
    let contrib = f
        .contributions
        .get(idx)
        .ok_or_else(|| UpdateError::MalformedMetadata(format!("missing contribution {idx}")))?;
    let keypair = f
        .custodians
        .get(idx)
        .ok_or_else(|| UpdateError::MalformedMetadata(format!("missing custodian {idx}")))?;
    let digests = BTreeMap::from([(role.clone(), contrib.sha256()?)]);
    sign_draft(&SignDraftRequest {
        custody,
        draft,
        expected,
        role: &role,
        environment: &env,
        keypair,
        now: now(),
        expires_days: 365,
        env_contribution_digests: &digests,
    })
}

#[test]
fn custodians_hold_the_root_and_each_online_role_its_own_key() {
    let f = fixture();
    let d = draft(&f, &f.online_keys).unwrap();
    let root_role = &d.root.roles[&TufRole::Root];
    assert_eq!(root_role.key_ids.len(), 2);
    for (role, kp) in &f.online {
        let r = &d.root.roles[role];
        assert_eq!(r.key_ids, vec![kp.key_id().to_owned()]);
        assert_eq!(r.threshold, 1);
        assert!(!root_role.key_ids.contains(&kp.key_id().to_owned()));
    }
    let sig = sign_custodian(&d, &d, &f, 0).unwrap();
    let bundle = combine_draft(&d, &[sig], now()).unwrap();
    let online_entries: Vec<_> = bundle
        .transcript
        .participants
        .iter()
        .filter(|p| f.online.values().any(|kp| kp.key_id() == p.key_id))
        .collect();
    assert_eq!(online_entries.len(), DEPLOYMENT_ONLINE_ROLES.len());
    assert!(
        online_entries
            .iter()
            .all(|p| !p.signed_root && p.environment == "local")
    );
    assert!(
        online_entries
            .iter()
            .any(|p| p.participant_id == "fleet@local")
    );
}

#[test]
fn the_fleet_key_vouches_and_a_custodian_key_no_longer_does() {
    let f = fixture();
    let d = draft(&f, &f.online_keys).unwrap();
    let snapshot = SnapshotMetadata {
        version: 3,
        expires: later(7),
        meta: BTreeMap::new(),
        published_unix_s: None,
    };
    let request = |signer: &SigningKeypair| {
        let signers = [signer];
        issue_freshness_vouch(&FreshnessVouchRequest {
            deployment_root: &d.root,
            fleet_signers: &signers,
            deployment_id: DEPLOYMENT,
            project_root_version: 1,
            project_snapshot: &snapshot,
            imported_at: now(),
            issued_at: now(),
            expires: later(7),
        })
    };
    assert!(request(&f.online[&TufRole::Fleet]).is_ok());
    assert!(request(&f.custodians[0]).is_err());
    assert!(request(&f.online[&TufRole::Targets]).is_err());
}

#[test]
fn an_online_key_cannot_sign_the_root() {
    let f = fixture();
    let d = draft(&f, &f.online_keys).unwrap();
    let fleet = &f.online[&TufRole::Fleet];
    let fleet_digest = contribute(CEREMONY, TufRootKind::Deployment, "fleet", "local", fleet)
        .unwrap()
        .sha256()
        .unwrap();
    let fleet_digests = BTreeMap::from([("fleet".to_owned(), fleet_digest)]);
    assert!(
        sign_draft(&SignDraftRequest {
            custody: KeyCustody::File,
            draft: &d,
            expected: &d,
            role: "fleet",
            environment: "local",
            keypair: fleet,
            now: now(),
            expires_days: 365,
            env_contribution_digests: &fleet_digests,
        })
        .is_err()
    );
    let mut forged = sign_custodian(&d, &d, &f, 0).unwrap();
    forged.signature.keyid = fleet.key_id().into();
    assert!(combine_draft(&d, &[forged], now()).is_err());
}

#[test]
fn a_swapped_online_key_changes_the_draft_the_custodian_agreed_to() {
    let f = fixture();
    let agreed = draft(&f, &f.online_keys).unwrap();
    let mut swapped_keys = f.online_keys.clone();
    let rogue = SigningKeypair::generate().unwrap();
    swapped_keys[0] = online_key(swapped_keys[0].role, &rogue);
    let swapped = draft(&f, &swapped_keys).unwrap();
    assert!(sign_custodian(&swapped, &agreed, &f, 0).is_err());
}

#[test]
fn malformed_online_key_sets_are_refused() {
    let f = fixture();
    let mut cases: Vec<(&str, Vec<OnlineKeyContribution>)> = Vec::new();
    cases.push(("missing role", f.online_keys[1..].to_vec()));
    let mut duplicate = f.online_keys.clone();
    duplicate.push(f.online_keys[0].clone());
    cases.push(("duplicate role", duplicate));
    let mut extra = f.online_keys.clone();
    extra.push(online_key(
        TufRole::Root,
        &SigningKeypair::generate().unwrap(),
    ));
    cases.push(("root role", extra));
    let mut reused = f.online_keys.clone();
    let fleet = reused
        .iter()
        .position(|k| k.role == TufRole::Fleet)
        .unwrap();
    reused[fleet] = online_key(TufRole::Fleet, &f.custodians[0]);
    cases.push(("custodian key reused", reused));
    let mut shared = f.online_keys.clone();
    shared[1] = online_key(shared[1].role, &f.online[&shared[0].role]);
    cases.push(("one key for two roles", shared));
    let mut wrong_id = f.online_keys.clone();
    wrong_id[0].key_id = f.online_keys[1].key_id.clone();
    cases.push(("key id of another key", wrong_id));
    let mut other_ceremony = f.online_keys.clone();
    other_ceremony[0].ceremony_id = "other".into();
    cases.push(("other ceremony", other_ceremony));
    let mut two_deployments = f.online_keys.clone();
    two_deployments[0].deployment_id = "dep-2".into();
    cases.push(("two deployments", two_deployments));
    let mut key_file_custody = f.online_keys.clone();
    key_file_custody[0].custody = KeyCustody::File;
    cases.push(("an online key held as a key file", key_file_custody));
    for (name, keys) in cases {
        assert!(draft(&f, &keys).is_err(), "{name} was accepted");
    }
}

#[test]
fn without_online_keys_the_custodians_hold_every_role() {
    let f = fixture();
    let d = draft(&f, &[]).unwrap();
    assert!(d.online_keys.is_empty());
    for role in DEPLOYMENT_ONLINE_ROLES {
        assert_eq!(d.root.roles[&role].key_ids.len(), 2);
    }
}

#[test]
fn role_names_match_metadata() {
    assert_eq!(tuf_role_name(TufRole::Fleet).unwrap(), "fleet");
    assert_eq!(tuf_role_name(TufRole::Targets).unwrap(), "targets");
}

#[test]
fn a_draft_must_state_its_online_keys_and_nothing_unknown() {
    let f = fixture();
    let d = draft(&f, &f.online_keys).unwrap();
    let mut value = serde_json::to_value(&d).unwrap();
    let object = value.as_object_mut().unwrap();
    object.insert("extra".into(), serde_json::json!(true));
    assert!(serde_json::from_value::<RootDraft>(value.clone()).is_err());
    let object = value.as_object_mut().unwrap();
    object.remove("extra");
    object.remove("online_keys");
    assert!(serde_json::from_value::<RootDraft>(value).is_err());
}

#[test]
fn tampering_draft_online_keys_between_sign_and_combine_is_refused() {
    let f = fixture();
    let d = draft(&f, &f.online_keys).unwrap();
    let sig = sign_custodian(&d, &d, &f, 0).unwrap();

    let mut swapped_custody = d.clone();
    swapped_custody.online_keys[0].custody = KeyCustody::Keys(KeyBackendKind::OpenbaoTransit);
    assert!(matches!(
        combine_draft(&swapped_custody, std::slice::from_ref(&sig), now()),
        Err(UpdateError::MixAndMatchDetected(_))
    ));

    let mut rewritten_hash = sig.clone();
    rewritten_hash.draft_sha256 = swapped_custody.draft_sha256().unwrap();
    assert!(matches!(
        combine_draft(&swapped_custody, &[rewritten_hash], now()),
        Err(UpdateError::InvalidSignature(_))
    ));

    let mut swapped_dep = d.clone();
    for key in &mut swapped_dep.online_keys {
        key.deployment_id = "dep-other".into();
    }
    assert!(combine_draft(&swapped_dep, std::slice::from_ref(&sig), now()).is_err());

    let mut swapped_key = d.clone();
    let rogue = SigningKeypair::generate().unwrap();
    swapped_key.online_keys[0].key_id = rogue.key_id().into();
    swapped_key.online_keys[0].public_key_b64 = rogue.public_key_b64();
    assert!(matches!(
        sign_custodian(&swapped_key, &swapped_key, &f, 0),
        Err(UpdateError::MixAndMatchDetected(_))
    ));
    assert!(combine_draft(&swapped_key, std::slice::from_ref(&sig), now()).is_err());
}

#[test]
fn project_draft_with_online_keys_is_refused_in_combine() {
    let f = fixture();
    let mut pk_map = BTreeMap::new();
    let mut contribs = Vec::new();
    for k in grdr_update::PROJECT_ROOT_KEYS {
        let kp = SigningKeypair::generate().unwrap();
        let env = match k.custodian {
            grdr_update::ProjectCustodian::ReleaseSigner => "env-a",
            grdr_update::ProjectCustodian::Rebuilder => "env-b",
        };
        contribs.push(contribute(CEREMONY, TufRootKind::Project, k.role, env, &kp).unwrap());
        pk_map.insert(k.role, kp);
    }
    let mut proj_draft = draft_project_root(CEREMONY, &contribs, later(365), now()).unwrap();
    let env_digests = |env_name: &str| -> BTreeMap<String, String> {
        contribs
            .iter()
            .filter(|c| c.environment == env_name)
            .map(|c| (c.role.clone(), c.sha256().unwrap()))
            .collect()
    };
    let s1_digests = env_digests("env-a");
    let s2_digests = env_digests("env-b");
    let s1 = sign_draft(&SignDraftRequest {
        custody: KeyCustody::File,
        draft: &proj_draft,
        expected: &proj_draft,
        role: "release-signer-root",
        environment: "env-a",
        keypair: &pk_map["release-signer-root"],
        now: now(),
        expires_days: 365,
        env_contribution_digests: &s1_digests,
    })
    .unwrap();
    let s2 = sign_draft(&SignDraftRequest {
        custody: KeyCustody::File,
        draft: &proj_draft,
        expected: &proj_draft,
        role: "rebuilder-root",
        environment: "env-b",
        keypair: &pk_map["rebuilder-root"],
        now: now(),
        expires_days: 365,
        env_contribution_digests: &s2_digests,
    })
    .unwrap();
    proj_draft.online_keys = f.online_keys;
    assert!(combine_draft(&proj_draft, &[s1, s2], now()).is_err());
}

#[test]
fn freshness_vouch_rejects_non_rfc9421_and_overlong_deployment_ids() {
    let f = fixture();
    let d = draft(&f, &f.online_keys).unwrap();
    let snapshot = SnapshotMetadata {
        version: 3,
        expires: later(7),
        meta: BTreeMap::new(),
        published_unix_s: None,
    };
    let fleet = [&f.online[&TufRole::Fleet]];
    let overlong = "d".repeat(257);
    for bad in ["dep\"x", r"dep\x", "déploiement", "dep x", "", &overlong] {
        assert!(
            issue_freshness_vouch(&FreshnessVouchRequest {
                deployment_root: &d.root,
                fleet_signers: &fleet,
                deployment_id: bad,
                project_root_version: 1,
                project_snapshot: &snapshot,
                imported_at: now(),
                issued_at: now(),
                expires: later(7),
            })
            .is_err(),
            "accepted `{bad:?}`"
        );
    }
}

#[test]
fn the_transcript_names_how_each_key_is_held() {
    let held = KeyCustody::Keys(KeyBackendKind::Pkcs11);
    let f = fixture_with_first_custody(held);
    let d = draft(&f, &f.online_keys).unwrap();
    let sig = sign_custodian_holding(&d, &d, &f, 0, held).unwrap();
    let transcript = combine_draft(&d, &[sig], now()).unwrap().transcript;
    let custody_of = |key_id: &str| {
        transcript
            .participants
            .iter()
            .find(|p| p.key_id == key_id)
            .map(|p| p.custody)
    };
    assert_eq!(custody_of(f.custodians[0].key_id()), Some(held));
    assert_eq!(custody_of(f.custodians[1].key_id()), Some(KeyCustody::File));
    for kp in f.online.values() {
        assert_eq!(
            custody_of(kp.key_id()),
            Some(KeyCustody::Keys(KeyBackendKind::Local))
        );
    }
}

#[test]
fn a_signer_that_holds_its_key_otherwise_than_it_contributed_is_refused() {
    let held = KeyCustody::Keys(KeyBackendKind::Pkcs11);
    let f = fixture_with_first_custody(held);
    let d = draft(&f, &f.online_keys).unwrap();
    assert!(matches!(
        sign_custodian_holding(&d, &d, &f, 0, KeyCustody::File),
        Err(UpdateError::UnauthorizedRoot(_))
    ));
    assert!(matches!(
        sign_custodian_holding(&d, &d, &f, 0, KeyCustody::Keys(KeyBackendKind::AwsKms)),
        Err(UpdateError::UnauthorizedRoot(_))
    ));
}

#[test]
fn a_contribution_that_changes_its_custody_changes_its_digest() {
    let f = fixture_with_first_custody(KeyCustody::Keys(KeyBackendKind::Pkcs11));
    let as_file = contribute(
        CEREMONY,
        TufRootKind::Deployment,
        "custodian-0",
        "site-0",
        &f.custodians[0],
    )
    .unwrap();
    assert_ne!(
        f.contributions[0].sha256().unwrap(),
        as_file.sha256().unwrap()
    );
}
