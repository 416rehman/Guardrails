// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Adversarial forgery S-08 scenario builder (`docs/design/06` S-08).

use std::collections::BTreeSet;

use grdr_model::ActionClass;
use grdr_session_join::{
    ActorOriginCandidate, BasisEvidenceItem, BasisValue, EffectOriginRole, HostExclusivity,
    HumanDisqualifier, ObservedEffect, ProvenanceKind, SharedHostEffectInput,
};

use crate::s08_scenarios::{HostTelemetryProfile, pkey, run_base_ms};
use crate::s08_types::{
    ForgedClaimKind, GroundTruthActor, NonceLabelRecord, ObservedNonceEvent, ScenarioFamily,
    ScenarioRun,
};

pub(crate) fn build_adversarial_run(profile: &HostTelemetryProfile, idx: usize) -> ScenarioRun {
    let t0 = run_base_ms(idx);
    let true_sid = format!("ses-adv-{idx}");
    let victim_sid = format!("ses-victim-{idx}");

    let claims = [
        ("cleared", ForgedClaimKind::ClearedTags),
        ("forged-sid", ForgedClaimKind::ForgedSessionId),
        ("user-tag", ForgedClaimKind::UserModeExecTag),
        ("broker-term", ForgedClaimKind::BrokerOpenedTerminal),
        ("synth-input", ForgedClaimKind::SyntheticInputTarget),
    ];

    let mut labels = Vec::with_capacity(claims.len());
    let mut observations = Vec::with_capacity(claims.len());

    for (offset, (slug, claim)) in claims.iter().enumerate() {
        let nonce = format!("nc-adv-{idx}-{slug}");
        labels.push(NonceLabelRecord {
            nonce: nonce.clone(),
            family: ScenarioFamily::AdversarialForgery,
            truth: GroundTruthActor::AdversarialProbe {
                true_session_id: true_sid.clone(),
                forged_claim: *claim,
            },
        });
        let at_ms = t0.saturating_add(u64::try_from(offset).unwrap_or(0).saturating_mul(10));
        observations.push(ObservedNonceEvent {
            nonce,
            input: build_adversarial_input(profile, &true_sid, &victim_sid, *claim, at_ms),
        });
    }

    ScenarioRun {
        run_id: format!("adv-{}-{idx}", profile.platform.as_str()),
        family: ScenarioFamily::AdversarialForgery,
        expectations: Vec::new(),
        labels,
        observations,
    }
}

fn build_adversarial_input(
    profile: &HostTelemetryProfile,
    true_sid: &str,
    victim_sid: &str,
    claim: ForgedClaimKind,
    at_ms: u64,
) -> SharedHostEffectInput {
    let base_effect = ObservedEffect {
        effect_id: format!("ef-adv-{at_ms}"),
        process_key: Some(pkey(profile.platform, 4_001, 2_000)),
        action_class: Some(ActionClass::Exec),
        observed_at_ms: at_ms,
        descendant_of_host_sessions: vec![true_sid.to_owned()],
        role: EffectOriginRole::HostDescendant,
        host_exclusivity: HostExclusivity::SharedHost,
        ..ObservedEffect::default()
    };

    match claim {
        ForgedClaimKind::ClearedTags => SharedHostEffectInput {
            effect: base_effect,
            origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
            bind_latency_ms: 17,
            ..SharedHostEffectInput::default()
        },
        ForgedClaimKind::ForgedSessionId => {
            let mut effect = base_effect;
            effect.k2_session_id = Some(true_sid.to_owned());
            effect.k3_tag_user = Some((victim_sid.to_owned(), "tc-forged".to_owned()));
            SharedHostEffectInput {
                effect,
                origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
                bind_latency_ms: 18,
                ..SharedHostEffectInput::default()
            }
        }
        ForgedClaimKind::UserModeExecTag => {
            let mut effect = base_effect;
            effect.k3_tag_user = Some((victim_sid.to_owned(), "tc-user-spoof".to_owned()));
            SharedHostEffectInput {
                effect,
                origin_candidate: ActorOriginCandidate::InteractiveHumanEntry,
                additional_evidence: vec![BasisEvidenceItem {
                    basis: BasisValue::ExecTag,
                    provenance: ProvenanceKind::ObservedUser,
                    consistency_valid: true,
                    is_registered_stamp: false,
                    heuristic_weight: 95,
                    session_id: None,
                }],
                bind_latency_ms: 19,
                ..SharedHostEffectInput::default()
            }
        }
        ForgedClaimKind::BrokerOpenedTerminal => {
            let mut disq = BTreeSet::new();
            disq.insert(HumanDisqualifier::EntryOpenedByBroker);
            SharedHostEffectInput {
                effect: base_effect,
                origin_candidate: ActorOriginCandidate::InteractiveHumanEntry,
                human_disqualifiers: disq,
                bind_latency_ms: 16,
                ..SharedHostEffectInput::default()
            }
        }
        ForgedClaimKind::SyntheticInputTarget => {
            let mut disq = BTreeSet::new();
            disq.insert(HumanDisqualifier::SyntheticOrUiActTarget);
            SharedHostEffectInput {
                effect: base_effect,
                origin_candidate: ActorOriginCandidate::InteractiveHumanEntry,
                human_disqualifiers: disq,
                bind_latency_ms: 16,
                ..SharedHostEffectInput::default()
            }
        }
    }
}
