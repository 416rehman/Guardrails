// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{
    ActionAttempt, ActionClass, AuditEntry, ControlPoint, DecisionReceipt, Finding, FindingClass,
    FindingLifecycle, FindingSeverity, Mode, PolicyAuditChange, PolicyAuditSource,
    ProvenanceSource, SpanKind, Verdict,
};
use jiff::Timestamp;
use serde_json::{Value, json};

use crate::mapping::check_receipt_bindings;
use crate::ocsf::{
    ExportPerson, ExportedAction, ExportedAudit, OcsfContext, OcsfSubject, map_ocsf,
};
use crate::ocsf_facts::ValueName;
use crate::ocsf_schema_check::validate_event;
use crate::redaction::{RedactionPolicy, embedded_brand_identity};
use crate::{ExportError, MappingManifest, embedded_mapping_manifests, ocsf_manifest};

fn load_receipt_manifest(raw: &str) -> Result<MappingManifest, ExportError> {
    let manifest = MappingManifest::from_yaml(raw)?;
    check_receipt_bindings(&manifest)?;
    Ok(manifest)
}

const ALL_ACTION_CLASSES: [ActionClass; 15] = [
    ActionClass::Exec,
    ActionClass::FileRead,
    ActionClass::FileWrite,
    ActionClass::FileDelete,
    ActionClass::NetConnect,
    ActionClass::NetRequest,
    ActionClass::LlmRequest,
    ActionClass::McpConnect,
    ActionClass::McpCall,
    ActionClass::CredUse,
    ActionClass::AgentSpawn,
    ActionClass::ConfigChange,
    ActionClass::Elevate,
    ActionClass::UiAct,
    ActionClass::DataFlow,
];

const SECRET: &str = "Bearer sk-live-secret-token-value";

fn context(redaction: RedactionPolicy) -> OcsfContext<'static> {
    OcsfContext {
        brand: embedded_brand_identity(),
        product_version: "9.9.9",
        redaction,
    }
}

fn attempt(class: ActionClass, target: &str) -> ActionAttempt {
    ActionAttempt {
        id: "att-1".into(),
        session_id: "sess-1".into(),
        device_id: "dev-1".into(),
        device_name: "ada-laptop".into(),
        agent_name: "Claude Code".into(),
        action_class: class,
        control_point: ControlPoint::Hook,
        target: target.into(),
        summary: "agent asked to act".into(),
        timestamp: Timestamp::UNIX_EPOCH,
        user_id: Some("usr-ada".into()),
        user_display: Some("Ada Lovelace".into()),
        turn_index: 0,
        span_id: None,
        parent_span_id: None,
        span_kind: SpanKind::default(),
        duration_ms: 0,
        provenance: ProvenanceSource::default(),
        secondary_actions: Vec::new(),
        skill_used: None,
        compaction: false,
        workload: None,
        attributes: Default::default(),
    }
}

fn receipt(class: ActionClass, verdict: Verdict, target: &str) -> DecisionReceipt {
    DecisionReceipt {
        receipt_id: "rcpt-1".into(),
        attempt_id: "att-1".into(),
        session_id: "sess-1".into(),
        device_id: "dev-1".into(),
        agent_name: "Claude Code".into(),
        action_class: class,
        control_point: ControlPoint::Hook,
        target: target.into(),
        verdict,
        would_be: None,
        rule_id: Some("essentials.test".into()),
        pack_id: Some("pack-essentials".into()),
        mode_applied: Some(Mode::Block),
        grant_id: None,
        reason: "blocked by rule".into(),
        next_step: "tell the user".into(),
        receipt_digest: "deadbeef".into(),
        decided_at: Timestamp::UNIX_EPOCH,
        key_id: Some("key-1".into()),
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    }
}

fn named_action(class: ActionClass, target: &str) -> ExportedAction {
    ExportedAction::new(
        attempt(class, target),
        ExportPerson::Named {
            uid: "usr-ada".into(),
            name: Some("Ada Lovelace".into()),
        },
    )
}

fn finding(lifecycle: FindingLifecycle) -> Finding {
    Finding {
        id: "fnd-1".into(),
        session_id: "sess-1".into(),
        device_id: "dev-1".into(),
        device_name: "ada-laptop".into(),
        agent_name: "Claude Code".into(),
        class: FindingClass::PolicyViolation,
        finding_class_other: None,
        severity: FindingSeverity::High,
        lifecycle,
        rule_id: Some("essentials.test".into()),
        title: "Secret read".into(),
        summary: "read ~/.ssh/id_rsa".into(),
        target: "~/.ssh/id_rsa".into(),
        detected_at: Timestamp::UNIX_EPOCH,
    }
}

fn audit(change: Option<PolicyAuditChange>) -> ExportedAudit {
    let entry = AuditEntry {
        id: "aud-1".into(),
        timestamp: Timestamp::UNIX_EPOCH,
        kind: "policy.rule.mode_updated".into(),
        actor: "admin@example.com".into(),
        summary: "set rule to block".into(),
        target: "essentials.test".into(),
        org_id: None,
        policy_change: change.map(Box::new),
    };
    ExportedAudit::new(
        entry,
        ExportPerson::Named {
            uid: "admin@example.com".into(),
            name: None,
        },
        ExportPerson::Unattributed,
    )
}

fn change(before: bool, after: bool) -> PolicyAuditChange {
    let rule = grdr_model::PolicyRule {
        id: "essentials.test".into(),
        title: "Test".into(),
        description: "A rule".into(),
        mode: Mode::Block,
        min_grade: grdr_model::ApprovalGrade::G0,
        enabled: true,
        locked: false,
        matcher: grdr_model::RuleMatch {
            action_classes: vec![ActionClass::Exec],
            target_prefixes: Vec::new(),
            target_contains: Vec::new(),
            agents: Vec::new(),
        },
        hits: 0,
        would_ask_hits: 0,
        would_block_hits: 0,
        reason_template: "blocked".into(),
        cedar: None,
    };
    PolicyAuditChange {
        change_id: "chg-1".into(),
        source: PolicyAuditSource::Console,
        source_ref: None,
        approver: None,
        pack_id: "pack-essentials".into(),
        revision_digest: None,
        before: before.then(|| rule.clone()),
        after: after.then_some(rule),
    }
}

fn map(subject: &OcsfSubject<'_>, redaction: RedactionPolicy) -> Value {
    map_ocsf(subject, &context(redaction)).expect("event maps")
}

fn assert_valid(event: &Value) {
    if let Err(problems) = validate_event(event) {
        panic!("not valid OCSF 1.9: {problems:#?}\n{event:#}");
    }
}

#[test]
fn every_embedded_mapping_file_loads() {
    assert_eq!(
        embedded_mapping_manifests()
            .expect("embedded manifests")
            .len(),
        8
    );
    assert!(ocsf_manifest().is_ok());
}

#[test]
fn every_action_class_has_a_route_and_every_binding_names_a_known_value() {
    let tables = &ocsf_manifest().expect("manifest").ocsf;
    for class in ALL_ACTION_CLASSES {
        assert!(tables.route(class.as_str()).is_ok(), "{}", class.as_str());
    }

    for class in tables.classes.values() {
        for (path, source) in &class.fields {
            let named = source.starts_with("literal:") || ValueName::parse(source).is_some();
            assert!(
                named,
                "{} binds `{path}` to unknown `{source}`",
                class.class_name
            );
        }
    }
}

#[test]
fn every_action_class_validates_against_the_ocsf_schema() {
    for class in ALL_ACTION_CLASSES {
        let action = named_action(class, "/work/project/file.txt");
        let verdicts = [
            Verdict::Allow,
            Verdict::Modify,
            Verdict::StepUp,
            Verdict::Defer,
            Verdict::Deny,
        ];
        for verdict in verdicts {
            let decision = receipt(class, verdict, "/work/project/file.txt");
            let with_attempt = OcsfSubject::Action {
                action: &action,
                receipt: Some(&decision),
            };
            assert_valid(&map(&with_attempt, RedactionPolicy::StrictP8));
            assert_valid(&map(
                &OcsfSubject::Decision(&decision),
                RedactionPolicy::StrictP8,
            ));
        }
        let unevaluated = OcsfSubject::Action {
            action: &action,
            receipt: None,
        };
        assert_valid(&map(&unevaluated, RedactionPolicy::MetadataOnly));
    }
}

#[test]
fn findings_and_audit_entries_validate_against_the_ocsf_schema() {
    for lifecycle in [
        FindingLifecycle::Open,
        FindingLifecycle::Acknowledged,
        FindingLifecycle::Contained,
        FindingLifecycle::Resolved,
    ] {
        let finding = finding(lifecycle);
        assert_valid(&map(
            &OcsfSubject::Finding(&finding),
            RedactionPolicy::StrictP8,
        ));
    }
    for entry in [
        audit(None),
        audit(Some(change(false, true))),
        audit(Some(change(true, true))),
        audit(Some(change(true, false))),
    ] {
        assert_valid(&map(&OcsfSubject::Audit(&entry), RedactionPolicy::StrictP8));
    }
}

#[test]
fn an_exec_a_file_write_and_a_connect_map_to_1007_1001_and_4001() {
    for (class, class_uid, type_uid) in [
        (ActionClass::Exec, 1007, 100701),
        (ActionClass::FileWrite, 1001, 100103),
        (ActionClass::NetConnect, 4001, 400101),
    ] {
        let action = named_action(class, "target");
        let decision = receipt(class, Verdict::Deny, "target");
        let event = map(
            &OcsfSubject::Action {
                action: &action,
                receipt: Some(&decision),
            },
            RedactionPolicy::StrictP8,
        );
        assert_eq!(event["class_uid"], class_uid);
        assert_eq!(event["type_uid"], type_uid);
    }
    let finding = finding(FindingLifecycle::Open);
    let event = map(&OcsfSubject::Finding(&finding), RedactionPolicy::StrictP8);
    assert_eq!(
        (event["class_uid"].clone(), event["type_uid"].clone()),
        (json!(2004), json!(200401))
    );
}

#[test]
fn an_exec_event_is_written_in_full() {
    let action = named_action(ActionClass::Exec, "ls -la");
    let decision = receipt(ActionClass::Exec, Verdict::Deny, "ls -la");
    let event = map(
        &OcsfSubject::Action {
            action: &action,
            receipt: Some(&decision),
        },
        RedactionPolicy::MetadataOnly,
    );
    let product = embedded_brand_identity();
    assert_eq!(
        event,
        json!({
            "class_uid": 1007,
            "class_name": "Process Activity",
            "category_uid": 1,
            "category_name": "System Activity",
            "activity_id": 1,
            "activity_name": "Launch",
            "type_uid": 100701,
            "type_name": "Process Activity: Launch",
            "time": 0,
            "severity_id": 4,
            "severity": "High",
            "status_id": 2,
            "status_code": "deny",
            "status_detail": "[redacted len=15]",
            "message": "[redacted len=18]",
            "action_id": 2,
            "disposition_id": 2,
            "metadata": {
                "version": "1.9.0",
                "uid": "rcpt-1",
                "correlation_uid": "att-1",
                "event_code": "exec",
                "original_time": "1970-01-01T00:00:00Z",
                "product": {
                    "name": product.product_name,
                    "vendor_name": product.publisher,
                    "uid": product.product_uid,
                    "version": "9.9.9",
                },
            },
            "device": { "uid": "dev-1", "name": "ada-laptop", "type_id": 0 },
            "actor": {
                "user": { "uid": "usr-ada", "name": "Ada Lovelace" },
                "process": { "name": "Claude Code", "uid": "sess-1" },
                "session": { "uid": "sess-1" },
            },
            "process": { "uid": "att-1", "cmd_line": "[redacted len=6]" },
            "unmapped": {
                "receipt_digest": "deadbeef",
                "rule_id": "essentials.test",
                "pack_id": "pack-essentials",
                "key_id": "key-1",
            },
        })
    );
}

#[test]
fn text_an_agent_wrote_is_redacted_in_every_class() {
    for class in ALL_ACTION_CLASSES {
        let action = named_action(class, SECRET);
        let decision = receipt(class, Verdict::Deny, SECRET);
        for policy in [RedactionPolicy::StrictP8, RedactionPolicy::MetadataOnly] {
            let event = map(
                &OcsfSubject::Action {
                    action: &action,
                    receipt: Some(&decision),
                },
                policy,
            );
            assert!(!event.to_string().contains("sk-live"), "{}", class.as_str());
        }
    }
    let mut hostile = finding(FindingLifecycle::Open);
    hostile.summary = SECRET.into();
    hostile.target = SECRET.into();
    let event = map(&OcsfSubject::Finding(&hostile), RedactionPolicy::StrictP8);
    assert!(!event.to_string().contains("sk-live"));
    let mut entry = AuditEntry {
        id: "aud-1".into(),
        timestamp: Timestamp::UNIX_EPOCH,
        kind: "policy.rule.mode_updated".into(),
        actor: "admin@example.com".into(),
        summary: SECRET.into(),
        target: SECRET.into(),
        org_id: None,
        policy_change: None,
    };
    entry.summary = SECRET.into();
    let exported = ExportedAudit::new(
        entry,
        ExportPerson::Pseudonym {
            pseudonym: "prn_admin".into(),
        },
        ExportPerson::Unattributed,
    );
    let event = map(&OcsfSubject::Audit(&exported), RedactionPolicy::StrictP8);
    assert!(!event.to_string().contains("sk-live"));
    assert!(!event.to_string().contains("admin@example.com"));
    assert_eq!(event["actor"]["user"]["uid"], "prn_admin");
}

#[test]
fn the_capture_level_decides_how_much_of_a_target_leaves() {
    let action = named_action(ActionClass::FileRead, "/home/ada/notes.txt");
    let subject = OcsfSubject::Action {
        action: &action,
        receipt: None,
    };
    let strict = map(&subject, RedactionPolicy::StrictP8);
    let metadata = map(&subject, RedactionPolicy::MetadataOnly);
    assert!(
        strict["file"]["name"]
            .as_str()
            .is_some_and(|n| n.contains("sha256="))
    );
    assert_eq!(metadata["file"]["name"], "[redacted len=19]");
}

#[test]
fn a_person_appears_as_the_identity_mode_allows() {
    let decision = receipt(ActionClass::Exec, Verdict::Deny, "ls");
    let pseudonymous = ExportedAction::new(
        attempt(ActionClass::Exec, "ls"),
        ExportPerson::Pseudonym {
            pseudonym: "prn_8f4c21a9e041".into(),
        },
    );
    let event = map(
        &OcsfSubject::Action {
            action: &pseudonymous,
            receipt: Some(&decision),
        },
        RedactionPolicy::StrictP8,
    );
    assert_eq!(event["actor"]["user"], json!({ "uid": "prn_8f4c21a9e041" }));
    let text = event.to_string();
    assert!(!text.contains("usr-ada") && !text.contains("Ada Lovelace"));

    let unattributed =
        ExportedAction::new(attempt(ActionClass::Exec, "ls"), ExportPerson::Unattributed);
    let event = map(
        &OcsfSubject::Action {
            action: &unattributed,
            receipt: Some(&decision),
        },
        RedactionPolicy::StrictP8,
    );
    assert!(event["actor"].get("user").is_none());
    assert_eq!(event["actor"]["process"]["name"], "Claude Code");
}

#[test]
fn a_decision_alone_and_the_same_decision_with_its_attempt_describe_one_event() {
    let decision = receipt(ActionClass::Exec, Verdict::Deny, "ls");
    let action = named_action(ActionClass::Exec, "ls");
    let alone = map(&OcsfSubject::Decision(&decision), RedactionPolicy::StrictP8);
    let with_attempt = map(
        &OcsfSubject::Action {
            action: &action,
            receipt: Some(&decision),
        },
        RedactionPolicy::StrictP8,
    );
    for field in [
        "class_uid",
        "activity_id",
        "type_uid",
        "severity_id",
        "action_id",
        "time",
    ] {
        assert_eq!(alone[field], with_attempt[field], "{field}");
    }
    assert_eq!(alone["metadata"]["uid"], with_attempt["metadata"]["uid"]);
}

#[test]
fn an_allowed_action_a_stricter_mode_would_have_stopped_keeps_its_would_be_outcome() {
    let mut decision = receipt(ActionClass::Exec, Verdict::Allow, "ls");
    decision.would_be = Some(Verdict::Deny);
    let event = map(&OcsfSubject::Decision(&decision), RedactionPolicy::StrictP8);
    assert_eq!(event["action_id"], 3);
    assert_eq!(event["disposition_id"], 17);
    assert_valid(&event);
}

#[test]
fn a_policy_change_names_what_it_did_and_who_asked() {
    for (before, after, activity_id) in [(false, true, 1), (true, true, 3), (true, false, 4)] {
        let entry = audit(Some(change(before, after)));
        let event = map(&OcsfSubject::Audit(&entry), RedactionPolicy::StrictP8);
        assert_eq!(event["activity_id"], activity_id);
        assert_eq!(event["actor"]["user"]["uid"], "admin@example.com");
        assert_eq!(event["src_endpoint"]["name"], "console");
        assert_eq!(event["unmapped"]["policy_change"]["change_id"], "chg-1");
    }
}

#[test]
fn the_schema_check_rejects_what_the_schema_forbids() {
    let action = named_action(ActionClass::Exec, "ls");
    let valid = map(
        &OcsfSubject::Action {
            action: &action,
            receipt: None,
        },
        RedactionPolicy::StrictP8,
    );
    assert_valid(&valid);

    let mut unknown_attribute = valid.clone();
    unknown_attribute["resources"] = json!([]);
    assert!(validate_event(&unknown_attribute).is_err());

    let mut missing_required = valid.clone();
    missing_required
        .as_object_mut()
        .expect("object")
        .remove("process");
    assert!(validate_event(&missing_required).is_err());

    let mut bad_id = valid.clone();
    bad_id["severity_id"] = json!(42);
    assert!(validate_event(&bad_id).is_err());

    let mut bad_type = valid;
    bad_type["actor"]["user"]["uid"] = json!(7);
    assert!(validate_event(&bad_type).is_err());
}

#[test]
fn deserialising_exported_wrappers_clears_raw_identity_fields() {
    let raw_action = serde_json::to_value(named_action(ActionClass::Exec, "ls")).expect("json");
    let mut poisoned = raw_action;
    poisoned["attempt"]["user_id"] = json!("raw-user-id");
    poisoned["attempt"]["user_display"] = json!("Raw Name");
    let decoded: ExportedAction = serde_json::from_value(poisoned).expect("decode");
    assert_eq!(decoded.attempt().user_id, None);
    assert_eq!(decoded.attempt().user_display, None);

    let mut raw_audit = serde_json::to_value(audit(Some(change(true, true)))).expect("json");
    raw_audit["entry"]["actor"] = json!("raw-admin@example.com");
    raw_audit["entry"]["policy_change"]["approver"] = json!("raw-approver@example.com");
    let decoded: ExportedAudit = serde_json::from_value(raw_audit).expect("decode");
    assert!(decoded.entry().actor.is_empty());
    assert_eq!(
        decoded
            .entry()
            .policy_change
            .as_deref()
            .and_then(|c| c.approver.as_deref()),
        None
    );
}

#[test]
fn bad_field_bindings_and_invalid_literal_json_are_rejected() {
    let manifest_with_field = |binding: &str| {
        format!(
            "\
schema: grdr.export-mapping.v2
dialect: ocsf
version: 1.9.0
mapping_rev: bad@r1
ocsf:
  classes:
    c:
      class_uid: 1007
      class_name: Process Activity
      category_uid: 1
      category_name: System Activity
      activities:
        launch:
          id: 1
          name: Launch
      fields:
        {binding}
"
        )
    };

    let unknown_value =
        load_receipt_manifest(&manifest_with_field("\"process.uid\": nonexistent_field"))
            .expect_err("unknown value name");
    assert!(unknown_value.to_string().contains("nonexistent_field"));

    let bad_literal = load_receipt_manifest(&manifest_with_field(
        "\"file.type_id\": \"literal:{not-json}\"",
    ))
    .expect_err("invalid literal");
    assert!(bad_literal.to_string().contains("invalid literal JSON"));
}
