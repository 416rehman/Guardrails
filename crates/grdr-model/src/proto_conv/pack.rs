// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_proto::common as pb;

use super::bounds::{
    capped_collect, capped_collect_from_embedded, check_list_len, model_repeated_item_limits,
};
use super::enums::{
    action_class_to_proto, approval_grade_to_proto, mode_to_proto, org_intel_signer_role_to_proto,
    proto_to_action_class, proto_to_approval_grade, proto_to_mode, proto_to_org_intel_signer_role,
};
use super::resources::parse_ts;
use crate::{ApprovalGrade, Mode, PolicyPack, PolicyRule, RuleMatch, SignedOrgIntelPack};

pub fn rule_match_to_proto(m: &RuleMatch) -> pb::RuleMatch {
    pb::RuleMatch {
        action_classes: m
            .action_classes
            .iter()
            .copied()
            .map(action_class_to_proto)
            .collect(),
        target_prefixes: m.target_prefixes.clone(),
        target_contains: m.target_contains.clone(),
        agents: m.agents.clone(),
        ..Default::default()
    }
}

pub fn proto_to_rule_match(m: pb::RuleMatch) -> Result<RuleMatch, String> {
    let limits = model_repeated_item_limits()?;
    for (field, len) in [
        ("rule_match.target_prefixes", m.target_prefixes.len()),
        ("rule_match.target_contains", m.target_contains.len()),
        ("rule_match.agents", m.agents.len()),
    ] {
        check_list_len(len, limits.rule_match_items, field)?;
    }
    let classes = capped_collect(
        m.action_classes,
        limits.rule_match_items,
        "rule_match.action_classes",
        |raw| {
            let tag = raw.to_i32();
            proto_to_action_class(raw).ok_or_else(|| format!("unsupported action_class tag {tag}"))
        },
    )?;
    Ok(RuleMatch {
        action_classes: classes,
        target_prefixes: m.target_prefixes,
        target_contains: m.target_contains,
        agents: m.agents,
    })
}

pub fn rule_to_proto(r: &PolicyRule) -> pb::PolicyRule {
    pb::PolicyRule {
        id: r.id.clone(),
        title: r.title.clone(),
        description: r.description.clone(),
        mode: mode_to_proto(r.mode),
        min_grade: approval_grade_to_proto(r.min_grade),
        enabled: r.enabled,
        locked: r.locked,
        matcher: rule_match_to_proto(&r.matcher).into(),
        hits: r.hits,
        would_ask_hits: r.would_ask_hits,
        would_block_hits: r.would_block_hits,
        reason_template: r.reason_template.clone(),
        cedar: r.cedar.clone(),
        ..Default::default()
    }
}

pub fn proto_to_rule(r: pb::PolicyRule) -> Result<PolicyRule, String> {
    Ok(PolicyRule {
        id: r.id,
        title: r.title,
        description: r.description,
        mode: proto_to_mode(r.mode).unwrap_or(Mode::Watch),
        min_grade: proto_to_approval_grade(r.min_grade).unwrap_or(ApprovalGrade::G1),
        enabled: r.enabled,
        locked: r.locked,
        matcher: r
            .matcher
            .into_option()
            .map(proto_to_rule_match)
            .transpose()?
            .unwrap_or(RuleMatch {
                action_classes: Vec::new(),
                target_prefixes: Vec::new(),
                target_contains: Vec::new(),
                agents: Vec::new(),
            }),
        hits: r.hits,
        would_ask_hits: r.would_ask_hits,
        would_block_hits: r.would_block_hits,
        reason_template: r.reason_template,
        cedar: r.cedar,
    })
}

pub fn pack_to_proto(p: &PolicyPack) -> pb::PolicyPack {
    pb::PolicyPack {
        id: p.id.clone(),
        name: p.name.clone(),
        description: p.description.clone(),
        version: p.version.clone(),
        channel: p.channel.clone(),
        rules: p.rules.iter().map(rule_to_proto).collect(),
        key_id: p.key_id.clone(),
        signature: p.signature.clone(),
        declared_reads: p.declared_reads.iter().cloned().collect(),
        ..Default::default()
    }
}

pub fn proto_to_pack(p: pb::PolicyPack) -> Result<PolicyPack, String> {
    let rules =
        capped_collect_from_embedded(p.rules, |l| l.pack_rules, "pack.rules", proto_to_rule)?;
    let declared_reads = capped_collect_from_embedded(
        p.declared_reads,
        |l| l.pack_declared_reads,
        "pack.declared_reads",
        Ok,
    )?
    .into_iter()
    .collect();
    Ok(PolicyPack {
        id: p.id,
        name: p.name,
        description: p.description,
        version: p.version,
        channel: p.channel,
        rules,
        declared_reads,
        key_id: p.key_id,
        signature: p.signature,
    })
}

pub fn signed_org_intel_pack_to_proto(p: &SignedOrgIntelPack) -> pb::SignedOrgIntelPack {
    pb::SignedOrgIntelPack {
        kind: p.kind.clone(),
        id: p.id.clone(),
        version: p.version,
        expires_at: p.expires_at.to_string(),
        mode: mode_to_proto(p.mode),
        signer_role: org_intel_signer_role_to_proto(p.signer_role),
        key_id: p.key_id.clone(),
        signature: p.signature.clone(),
        pack: p.pack.clone(),
        ..Default::default()
    }
}

pub fn proto_to_signed_org_intel_pack(
    p: pb::SignedOrgIntelPack,
) -> Result<SignedOrgIntelPack, String> {
    let expires_at = parse_ts(&p.expires_at)?;
    let mode = proto_to_mode(p.mode).ok_or_else(|| "invalid org-intel mode".to_owned())?;
    let signer_role = proto_to_org_intel_signer_role(p.signer_role)
        .ok_or_else(|| "invalid org-intel signer_role".to_owned())?;
    Ok(SignedOrgIntelPack {
        kind: p.kind,
        id: p.id,
        version: p.version,
        expires_at,
        mode,
        signer_role,
        key_id: p.key_id,
        signature: p.signature,
        pack: p.pack,
    })
}
