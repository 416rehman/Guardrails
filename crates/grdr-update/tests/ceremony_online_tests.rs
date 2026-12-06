// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use grdr_crypto::SigningKeypair;
use grdr_update::{
    CeremonyContribution, DEPLOYMENT_ONLINE_ROLES, FreshnessVouchRequest, OnlineKeyContribution,
    RootDraft, SignatureAlgorithm, SnapshotMetadata, TufRole, TufRootKind, UpdateError,
    combine_draft, contribute, draft_deployment_root, issue_freshness_vouch, sign_draft,
    tuf_role_name,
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
        custody: "local".into(),
        key_id: kp.key_id().into(),
        public_key_b64: kp.public_key_b64(),
        algorithm: SignatureAlgorithm::Ed25519,
    }
}

fn fixture() -> Fixture {
    let custodians: Vec<_> = (0..2)
        .map(|_| SigningKeypair::generate().unwrap())
        .collect();
    let contributions = custodians
        .iter()
        .enumerate()
        .map(|(i, kp)| {
            contribute(
                CEREMONY,
                TufRootKind::Deployment,
                &format!("custodian-{i}"),
                &format!("site-{i}"),
                kp,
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
    let sig = sign_draft(&d, &d, "custodian-0", "site-0", &f.custodians[0]).unwrap();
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
    assert!(sign_draft(&d, &d, "fleet", "local", fleet).is_err());
    let mut forged = sign_draft(&d, &d, "custodian-0", "site-0", &f.custodians[0]).unwrap();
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
    assert!(sign_draft(&swapped, &agreed, "custodian-0", "site-0", &f.custodians[0]).is_err());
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
    let mut no_custody = f.online_keys.clone();
    no_custody[0].custody = " ".into();
    cases.push(("no custody", no_custody));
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
