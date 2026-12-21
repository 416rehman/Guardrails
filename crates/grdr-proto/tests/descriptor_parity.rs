// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Machine-checked parity tests linking `descriptors/proto.binpb` to Rust codecs and method tables.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use grdr_proto::buffa::type_registry::TypeRegistry;
use grdr_proto::buffa::{Enumeration as _, Message as _, MessageName as _};
use grdr_proto::canonical::{
    bootstrap,
    common_types::{
        ClockReading, DecimalInput, Digest, ExecutableRef, MessageArg, MessageRef, PathRef,
        ProtoDuration, ProtoTimestamp, Redaction, Sealed, TargetRef, TraceContext,
    },
    decide, decision, embed, entity, event, export, feed, finding, fleet,
    governance::assurance,
    identity, ingest, inventory, local, provider,
};
use grdr_proto::common::{
    AuditClass, ConfirmClass, IdempotencyLevel, Mode, RateClass, Verdict, served_methods,
};
use grdr_proto::descriptor::{
    DescriptorSet, EnumDescriptor, MessageDescriptor, load_embedded_descriptor_set,
    read_string_option, read_varint_option,
};
use grdr_proto::proto3_json::{
    ProtoJsonError, ProtoJsonOptions, decode_proto3_json_slice, validate_json_bytes,
};
use grdr_proto::unknown_fields::KnownFieldTags;
use grdr_proto::wire_lookup::{
    enum_from_wire_exact, enum_from_wire_or_proto, enum_to_wire_name, parse_enum_json,
};

fn audit_wire_to_rust(raw: u64) -> Result<AuditClass, String> {
    match raw {
        1 => Ok(AuditClass::None),
        2 => Ok(AuditClass::Read),
        3 => Ok(AuditClass::SensitiveRead),
        4 => Ok(AuditClass::Mutation),
        5 => Ok(AuditClass::CriticalMutation),
        other => Err(format!("unexpected AuditClass wire value {other}")),
    }
}

fn rate_wire_to_rust(raw: u64) -> Result<RateClass, String> {
    match raw {
        1 => Ok(RateClass::Health),
        2 => Ok(RateClass::Standard),
        3 => Ok(RateClass::Interactive),
        4 => Ok(RateClass::Critical),
        5 => Ok(RateClass::Bulk),
        6 => Ok(RateClass::Ingest),
        other => Err(format!("unexpected RateClass wire value {other}")),
    }
}

fn confirm_wire_to_rust(raw: u64) -> Result<ConfirmClass, String> {
    match raw {
        1 => Ok(ConfirmClass::None),
        2 => Ok(ConfirmClass::Consequence),
        3 => Ok(ConfirmClass::Typed),
        4 => Ok(ConfirmClass::Propose),
        5 => Ok(ConfirmClass::Quorum),
        other => Err(format!("unexpected ConfirmClass wire value {other}")),
    }
}

fn idempotency_wire_to_rust(raw: u64) -> Result<IdempotencyLevel, String> {
    match raw {
        0 => Ok(IdempotencyLevel::Unknown),
        1 => Ok(IdempotencyLevel::NoSideEffects),
        other => Err(format!("unexpected IdempotencyLevel wire value {other}")),
    }
}

struct MethodOptionTags {
    permission: i32,
    audit: i32,
    rate: i32,
    confirm: i32,
    mcp_exposed: i32,
    no_store: i32,
    idempotency: i32,
}

fn resolve_method_option_tags(set: &DescriptorSet) -> Result<MethodOptionTags, String> {
    let options_file = set
        .files
        .iter()
        .find(|f| f.package == "grdr.common.v1alpha1" && f.name.ends_with("options.proto"))
        .ok_or_else(|| "options.proto missing from proto.binpb".to_owned())?;
    let mut tags = BTreeMap::new();
    for ext in &options_file.extensions {
        if ext.extendee == ".google.protobuf.MethodOptions" {
            tags.insert(ext.name.as_str(), ext.number);
        }
    }
    let desc_file = set
        .files
        .iter()
        .find(|f| f.package == "google.protobuf" && f.name == "google/protobuf/descriptor.proto")
        .ok_or_else(|| "google/protobuf/descriptor.proto missing from proto.binpb".to_owned())?;
    let method_options_msg = desc_file
        .messages
        .iter()
        .find(|m| m.name == "MethodOptions")
        .ok_or_else(|| "MethodOptions missing from descriptor.proto".to_owned())?;
    let idem_tag = method_options_msg
        .fields
        .iter()
        .find(|f| f.name == "idempotency_level")
        .ok_or_else(|| "MethodOptions.idempotency_level missing".to_owned())?
        .number;
    let get = |k: &str| {
        tags.get(k)
            .copied()
            .ok_or_else(|| format!("MethodOptions.{k} missing"))
    };
    Ok(MethodOptionTags {
        permission: get("permission")?,
        audit: get("audit")?,
        rate: get("rate_class")?,
        confirm: get("confirm")?,
        mcp_exposed: get("mcp_exposed")?,
        no_store: get("no_store")?,
        idempotency: idem_tag,
    })
}

fn ensure(cond: bool, msg: String) -> Result<(), String> {
    if cond { Ok(()) } else { Err(msg) }
}

fn ensure_eq<T: PartialEq + core::fmt::Debug>(a: &T, b: &T, ctx: &str) -> Result<(), String> {
    if a == b {
        Ok(())
    } else {
        Err(format!("{ctx}: left={a:?}, right={b:?}"))
    }
}

#[test]
fn proto_binpb_api_rpc_options_match_method_tables_one_to_one() -> Result<(), String> {
    let set = load_embedded_descriptor_set().map_err(|e| e.to_string())?;
    let tags = resolve_method_option_tags(&set)?;

    let mut rust_methods = BTreeMap::new();
    for entry in served_methods() {
        let prev = rust_methods.insert((entry.service, entry.method), entry);
        ensure(
            prev.is_none(),
            format!("duplicate Rust method {}.{}", entry.service, entry.method),
        )?;
    }

    let mut proto_methods = BTreeSet::new();
    for file in &set.files {
        if !file.package.starts_with("grdr.api.") && file.package != "grdr.operator.v1alpha1" {
            continue;
        }
        for svc in &file.services {
            let served_subset = svc.name == "OperatorPlaneService";
            if file.package == "grdr.operator.v1alpha1"
                && svc.name != "OperatorService"
                && !served_subset
            {
                continue;
            }
            let svc_fqn = format!("{}.{}", file.package, svc.name);
            for method in &svc.methods {
                let key = (svc_fqn.as_str(), method.name.as_str());
                if served_subset && !rust_methods.contains_key(&key) {
                    continue;
                }
                ensure(
                    proto_methods.insert((svc_fqn.clone(), method.name.clone())),
                    format!("duplicate proto method {}.{}", svc_fqn, method.name),
                )?;
                let rust = rust_methods.get(&key).ok_or_else(|| {
                    format!(
                        "proto RPC {}.{} missing from Rust tables",
                        svc_fqn, method.name
                    )
                })?;

                let permission = read_string_option(&method.raw_options, tags.permission)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("missing permission on {}.{}", svc_fqn, method.name))?;
                let audit = read_varint_option(&method.raw_options, tags.audit)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("missing audit on {}.{}", svc_fqn, method.name))?;
                let rate = read_varint_option(&method.raw_options, tags.rate)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("missing rate_class on {}.{}", svc_fqn, method.name))?;
                let confirm = read_varint_option(&method.raw_options, tags.confirm)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("missing confirm on {}.{}", svc_fqn, method.name))?;
                let mcp = read_varint_option(&method.raw_options, tags.mcp_exposed)
                    .map_err(|e| e.to_string())?
                    .unwrap_or(0)
                    != 0;
                let no_store = read_varint_option(&method.raw_options, tags.no_store)
                    .map_err(|e| e.to_string())?
                    .unwrap_or(0)
                    != 0;
                let idem = read_varint_option(&method.raw_options, tags.idempotency)
                    .map_err(|e| e.to_string())?
                    .unwrap_or(0);

                ensure_eq(
                    &permission.as_str(),
                    &rust.permission,
                    &format!("permission drift on {}.{}", svc_fqn, method.name),
                )?;
                ensure_eq(
                    &audit_wire_to_rust(audit)?,
                    &rust.audit,
                    &format!("audit drift on {}.{}", svc_fqn, method.name),
                )?;
                ensure_eq(
                    &rate_wire_to_rust(rate)?,
                    &rust.rate_class,
                    &format!("rate drift on {}.{}", svc_fqn, method.name),
                )?;
                ensure_eq(
                    &confirm_wire_to_rust(confirm)?,
                    &rust.confirm,
                    &format!("confirm drift on {}.{}", svc_fqn, method.name),
                )?;
                ensure_eq(
                    &mcp,
                    &rust.mcp_exposed,
                    &format!("mcp_exposed drift on {}.{}", svc_fqn, method.name),
                )?;
                ensure_eq(
                    &no_store,
                    &rust.no_store,
                    &format!("no_store drift on {}.{}", svc_fqn, method.name),
                )?;
                ensure_eq(
                    &idempotency_wire_to_rust(idem)?,
                    &rust.idempotency,
                    &format!("idempotency_level drift on {}.{}", svc_fqn, method.name),
                )?;
            }
        }
    }

    ensure_eq(
        &proto_methods.len(),
        &rust_methods.len(),
        "mismatch between served proto RPC count and Rust method tables",
    )?;
    Ok(())
}

fn collect_messages<'a>(
    pkg: &str,
    prefix: &str,
    msgs: &'a [MessageDescriptor],
    out: &mut BTreeMap<String, &'a MessageDescriptor>,
) {
    for msg in msgs {
        if msg.is_map_entry {
            continue;
        }
        let full = if prefix.is_empty() {
            format!("{pkg}.{}", msg.name)
        } else {
            format!("{prefix}.{}", msg.name)
        };
        collect_messages(pkg, &full, &msg.nested_messages, out);
        out.insert(full, msg);
    }
}

fn is_buffa_covered_package(pkg: &str) -> bool {
    pkg == "grdr.common.v1alpha1" || pkg == "grdr.operator.v1alpha1" || pkg.starts_with("grdr.api.")
}

fn collect_enums<'a>(
    pkg: &str,
    prefix: &str,
    file_enums: &'a [EnumDescriptor],
    msgs: &'a [MessageDescriptor],
    out: &mut BTreeMap<String, &'a EnumDescriptor>,
) {
    for enm in file_enums {
        let full = if prefix.is_empty() {
            format!("{pkg}.{}", enm.name)
        } else {
            format!("{prefix}.{}", enm.name)
        };
        out.insert(full, enm);
    }
    for msg in msgs {
        if msg.is_map_entry {
            continue;
        }
        let full = if prefix.is_empty() {
            format!("{pkg}.{}", msg.name)
        } else {
            format!("{prefix}.{}", msg.name)
        };
        collect_enums(pkg, &full, &msg.nested_enums, &msg.nested_messages, out);
    }
}

fn register_api_types(reg: &mut TypeRegistry) {
    use grdr_proto::generated::grdr::api;
    api::activity::v1alpha1::register_types(reg);
    api::inventory::v1alpha1::register_types(reg);
    api::operations::v1alpha1::register_types(reg);
    api::overview::v1alpha1::register_types(reg);
    api::policy::v1alpha1::register_types(reg);
    api::response::v1alpha1::register_types(reg);
    api::surfaces::v1alpha1::register_types(reg);
    api::tenancy::v1alpha1::register_types(reg);
    api::verdict::v1alpha1::register_types(reg);
}

fn register_realm_types() -> (TypeRegistry, TypeRegistry, TypeRegistry) {
    let mut common_reg = TypeRegistry::new();
    grdr_proto::generated::grdr::common::v1alpha1::register_types(&mut common_reg);

    let mut api_reg = TypeRegistry::new();
    register_api_types(&mut api_reg);

    let mut operator_reg = TypeRegistry::new();
    grdr_proto::generated::grdr::operator::v1alpha1::register_types(&mut operator_reg);

    (common_reg, api_reg, operator_reg)
}

fn find_enum_impl_block<'a>(src: &'a str, enum_name: &str) -> Result<&'a str, String> {
    let marker = format!("impl ::buffa::Enumeration for {enum_name} {{");
    let (_, rest) = src
        .split_once(&marker)
        .ok_or_else(|| format!("missing `{marker}` in generated Buffa file"))?;
    let mut depth = 1usize;
    for (idx, ch) in rest.char_indices() {
        match ch {
            '{' => depth = depth.saturating_add(1),
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return rest
                        .get(..idx)
                        .ok_or_else(|| format!("invalid brace boundary for `{marker}`"));
                }
            }
            _ => {}
        }
    }
    Err(format!("unterminated `{marker}` block"))
}

fn proto_binpb_canonical_file_map(set: &DescriptorSet) -> Result<BTreeMap<String, String>, String> {
    let gen_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/gen");
    let gen_mod_src = std::fs::read_to_string(gen_dir.join("mod.rs"))
        .map_err(|e| format!("failed reading src/gen/mod.rs: {e}"))?;
    let lib_src =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"))
            .map_err(|e| format!("failed reading src/lib.rs: {e}"))?;

    let mut out = BTreeMap::new();
    let mut checked_pkgs = BTreeSet::new();
    for file in &set.files {
        if !is_buffa_covered_package(&file.package) {
            continue;
        }
        if checked_pkgs.insert(file.package.clone()) {
            let pkg_mod_file = format!("{}.mod.rs", file.package);
            ensure(
                gen_mod_src.contains(&format!("include!(\"{pkg_mod_file}\");")),
                format!("src/gen/mod.rs missing generated package `{pkg_mod_file}`"),
            )?;
            if let Some(area) = file
                .package
                .strip_prefix("grdr.api.")
                .and_then(|rest| rest.strip_suffix(".v1alpha1"))
            {
                let api_export =
                    format!("pub use crate::generated::grdr::api::{area}::v1alpha1 as {area};");
                ensure(
                    lib_src.contains(&api_export),
                    format!(
                        "src/lib.rs missing `grdr_proto::api` re-export for `{}`",
                        file.package
                    ),
                )?;
            }
        }
        let stem = file
            .name
            .strip_suffix(".proto")
            .ok_or_else(|| format!("unexpected proto file name `{}`", file.name))?
            .replace('/', ".");
        let rs_name = format!("{stem}.rs");
        let rs_path = gen_dir.join(&rs_name);
        let rs_src = std::fs::read_to_string(&rs_path)
            .map_err(|e| format!("missing generated Buffa file `{}`: {e}", rs_path.display()))?;
        ensure(
            rs_src.starts_with("// @generated by buffa-codegen. DO NOT EDIT."),
            format!("generated file `{rs_name}` missing @generated header"),
        )?;
        let pkg_mod_src = std::fs::read_to_string(gen_dir.join(format!("{}.mod.rs", file.package)))
            .map_err(|e| format!("missing package mod.rs for `{}`: {e}", file.package))?;
        ensure(
            pkg_mod_src.contains(&format!("include!(\"{rs_name}\");")),
            format!("{}.mod.rs missing include for `{rs_name}`", file.package),
        )?;
        out.insert(file.name.clone(), rs_src);
    }
    Ok(out)
}

#[test]
fn proto_binpb_generated_messages_and_enums_have_buffa_codegen() -> Result<(), String> {
    let set = load_embedded_descriptor_set().map_err(|e| e.to_string())?;
    let file_sources = proto_binpb_canonical_file_map(&set)?;
    let (common_reg, api_reg, operator_reg) = register_realm_types();

    let mut message_count = 0usize;
    let mut enum_count = 0usize;
    let mut covered_packages = BTreeSet::new();

    for file in &set.files {
        if !is_buffa_covered_package(&file.package) {
            continue;
        }
        covered_packages.insert(file.package.clone());
        let rs_src = file_sources
            .get(&file.name)
            .ok_or_else(|| format!("missing generated file map entry for `{}`", file.name))?;

        let reg = if file.package == "grdr.common.v1alpha1" {
            &common_reg
        } else if file.package == "grdr.operator.v1alpha1" {
            &operator_reg
        } else {
            &api_reg
        };

        let mut msgs = BTreeMap::new();
        collect_messages(&file.package, "", &file.messages, &mut msgs);
        for full_name in msgs.keys() {
            let type_url = format!("type.googleapis.com/{full_name}");
            let entry = reg.json_any_by_url(&type_url).ok_or_else(|| {
                format!("generated Buffa TypeRegistry missing message `{full_name}`")
            })?;
            ensure(
                rs_src.contains(&format!(
                    "pub const TYPE_URL: &'static str = \"{type_url}\";"
                )),
                format!(
                    "generated Rust code in `{}` missing `{type_url}`",
                    file.name
                ),
            )?;
            (entry.to_json)(&[]).map_err(|e| {
                format!("Buffa binary-to-JSON smoke check failed for `{full_name}`: {e}")
            })?;
            (entry.from_json)(serde_json::json!({})).map_err(|e| {
                format!("Buffa JSON-to-binary smoke check failed for `{full_name}`: {e}")
            })?;
            message_count = message_count.saturating_add(1);
        }

        let mut enums = BTreeMap::new();
        collect_enums(&file.package, "", &file.enums, &file.messages, &mut enums);
        for (enum_fqn, enm) in enums {
            ensure(
                rs_src.contains(&format!("pub enum {} {{", enm.name)),
                format!(
                    "generated Rust code in `{}` missing `pub enum {}`",
                    file.name, enm.name
                ),
            )?;
            let impl_block = find_enum_impl_block(rs_src, &enm.name)?;
            for val in &enm.values {
                ensure(
                    impl_block.contains(&format!("\"{}\"", val.name)),
                    format!(
                        "generated enum `{enum_fqn}` missing value name `{}`",
                        val.name
                    ),
                )?;
                ensure(
                    impl_block.contains(&format!(" {}i32 =>", val.number)),
                    format!(
                        "generated enum `{enum_fqn}` missing value number `{}`",
                        val.number
                    ),
                )?;
                ensure_eq(
                    &grdr_proto::wire_lookup::enum_to_proto_name(&enum_fqn, val.number),
                    &Some(val.name.as_str()),
                    &format!(
                        "descriptor wire_lookup mismatch on `{enum_fqn}.{}`",
                        val.name
                    ),
                )?;
            }
            enum_count = enum_count.saturating_add(1);
        }
    }

    ensure(
        covered_packages.contains("grdr.common.v1alpha1")
            && covered_packages.contains("grdr.operator.v1alpha1")
            && covered_packages.iter().any(|p| p.starts_with("grdr.api.")),
        format!("missing expected covered package groups: {covered_packages:?}"),
    )?;
    ensure(
        message_count > 100,
        format!("unexpectedly low covered message count: {message_count}"),
    )?;
    ensure(
        enum_count > 30,
        format!("unexpectedly low covered enum count: {enum_count}"),
    )?;
    Ok(())
}

#[test]
fn proto_binpb_canonical_messages_match_known_field_tags() -> Result<(), String> {
    let set = load_embedded_descriptor_set().map_err(|e| e.to_string())?;
    let mut proto_msgs = BTreeMap::new();
    for file in &set.files {
        if file.package.starts_with("grdr.") {
            collect_messages(&file.package, "", &file.messages, &mut proto_msgs);
        }
    }

    let expected_canonical: &[(&str, &[u32])] = &[
        (
            "grdr.common.v1alpha1.ClockReading",
            ClockReading::KNOWN_TAGS,
        ),
        ("grdr.common.v1alpha1.Digest", Digest::KNOWN_TAGS),
        (
            "grdr.common.v1alpha1.TraceContext",
            TraceContext::KNOWN_TAGS,
        ),
        ("grdr.common.v1alpha1.PathRef", PathRef::KNOWN_TAGS),
        (
            "grdr.common.v1alpha1.ExecutableRef",
            ExecutableRef::KNOWN_TAGS,
        ),
        ("grdr.common.v1alpha1.TargetRef", TargetRef::KNOWN_TAGS),
        ("grdr.common.v1alpha1.Redaction", Redaction::KNOWN_TAGS),
        ("grdr.common.v1alpha1.Sealed", Sealed::KNOWN_TAGS),
        (
            "grdr.common.v1alpha1.DecimalInput",
            DecimalInput::KNOWN_TAGS,
        ),
        ("grdr.common.v1alpha1.MessageArg", MessageArg::KNOWN_TAGS),
        ("grdr.common.v1alpha1.MessageRef", MessageRef::KNOWN_TAGS),
        (
            "grdr.entity.v1alpha1.Organisation",
            entity::Organisation::KNOWN_TAGS,
        ),
        ("grdr.entity.v1alpha1.Device", entity::Device::KNOWN_TAGS),
        (
            "grdr.entity.v1alpha1.Principal",
            entity::Principal::KNOWN_TAGS,
        ),
        (
            "grdr.entity.v1alpha1.AgentType",
            entity::AgentType::KNOWN_TAGS,
        ),
        (
            "grdr.entity.v1alpha1.AgentInstance",
            entity::AgentInstance::KNOWN_TAGS,
        ),
        ("grdr.entity.v1alpha1.Session", entity::Session::KNOWN_TAGS),
        (
            "grdr.entity.v1alpha1.ToolCall",
            entity::ToolCall::KNOWN_TAGS,
        ),
        (
            "grdr.entity.v1alpha1.McpServer",
            entity::McpServer::KNOWN_TAGS,
        ),
        (
            "grdr.entity.v1alpha1.Artifact",
            entity::Artifact::KNOWN_TAGS,
        ),
        ("grdr.event.v1alpha1.Source", event::Source::KNOWN_TAGS),
        (
            "grdr.event.v1alpha1.ActorChain",
            event::ActorChain::KNOWN_TAGS,
        ),
        (
            "grdr.event.v1alpha1.Attribution",
            event::Attribution::KNOWN_TAGS,
        ),
        (
            "grdr.event.v1alpha1.FiveWayCommitments",
            event::FiveWayCommitments::KNOWN_TAGS,
        ),
        (
            "grdr.event.v1alpha1.MerkleRollupProof",
            event::MerkleRollupProof::KNOWN_TAGS,
        ),
        (
            "grdr.event.v1alpha1.Integrity",
            event::Integrity::KNOWN_TAGS,
        ),
        ("grdr.event.v1alpha1.Envelope", event::Envelope::KNOWN_TAGS),
        (
            "grdr.event.v1alpha1.DeterministicFact",
            event::DeterministicFact::KNOWN_TAGS,
        ),
        (
            "grdr.event.v1alpha1.SecondaryActionRef",
            event::SecondaryActionRef::KNOWN_TAGS,
        ),
        (
            "grdr.event.v1alpha1.ExecAction",
            event::ExecAction::KNOWN_TAGS,
        ),
        (
            "grdr.event.v1alpha1.FileAction",
            event::FileAction::KNOWN_TAGS,
        ),
        (
            "grdr.event.v1alpha1.NetAction",
            event::NetAction::KNOWN_TAGS,
        ),
        (
            "grdr.event.v1alpha1.McpAction",
            event::McpAction::KNOWN_TAGS,
        ),
        (
            "grdr.event.v1alpha1.LlmAction",
            event::LlmAction::KNOWN_TAGS,
        ),
        (
            "grdr.event.v1alpha1.CredAction",
            event::CredAction::KNOWN_TAGS,
        ),
        (
            "grdr.event.v1alpha1.ElevateAction",
            event::ElevateAction::KNOWN_TAGS,
        ),
        ("grdr.event.v1alpha1.Action", event::Action::KNOWN_TAGS),
        (
            "grdr.event.v1alpha1.ActionRollup",
            event::ActionRollup::KNOWN_TAGS,
        ),
        (
            "grdr.event.v1alpha1.SessionLifecycleEvent",
            event::SessionLifecycleEvent::KNOWN_TAGS,
        ),
        (
            "grdr.event.v1alpha1.HealthEvent",
            event::HealthEvent::KNOWN_TAGS,
        ),
        (
            "grdr.event.v1alpha1.ConfigEvent",
            event::ConfigEvent::KNOWN_TAGS,
        ),
        ("grdr.event.v1alpha1.Event", event::Event::KNOWN_TAGS),
        (
            "grdr.decision.v1alpha1.Verdict",
            decision::Verdict::KNOWN_TAGS,
        ),
        ("grdr.decision.v1alpha1.Grant", decision::Grant::KNOWN_TAGS),
        (
            "grdr.decision.v1alpha1.Receipt",
            decision::Receipt::KNOWN_TAGS,
        ),
        (
            "grdr.decision.v1alpha1.Expectation",
            decision::Expectation::KNOWN_TAGS,
        ),
        (
            "grdr.decision.v1alpha1.DecisionRecord",
            decision::DecisionRecord::KNOWN_TAGS,
        ),
        (
            "grdr.finding.v1alpha1.EvidenceSpan",
            finding::EvidenceSpan::KNOWN_TAGS,
        ),
        (
            "grdr.finding.v1alpha1.Observable",
            finding::Observable::KNOWN_TAGS,
        ),
        (
            "grdr.finding.v1alpha1.SuppressionScope",
            finding::SuppressionScope::KNOWN_TAGS,
        ),
        (
            "grdr.finding.v1alpha1.Suppression",
            finding::Suppression::KNOWN_TAGS,
        ),
        (
            "grdr.finding.v1alpha1.Finding",
            finding::Finding::KNOWN_TAGS,
        ),
        (
            "grdr.finding.v1alpha1.Incident",
            finding::Incident::KNOWN_TAGS,
        ),
        (
            "grdr.assurance.v1alpha1.ControlPointCapability",
            assurance::ControlPointCapability::KNOWN_TAGS,
        ),
        (
            "grdr.assurance.v1alpha1.CapabilityProbeResult",
            assurance::CapabilityProbeResult::KNOWN_TAGS,
        ),
        (
            "grdr.assurance.v1alpha1.AssuranceRecord",
            assurance::AssuranceRecord::KNOWN_TAGS,
        ),
        (
            "grdr.inventory.v1alpha1.DiscoveryEvidence",
            inventory::DiscoveryEvidence::KNOWN_TAGS,
        ),
        (
            "grdr.inventory.v1alpha1.DeclaredToolSpec",
            inventory::DeclaredToolSpec::KNOWN_TAGS,
        ),
        (
            "grdr.inventory.v1alpha1.AgentDeclaration",
            inventory::AgentDeclaration::KNOWN_TAGS,
        ),
        (
            "grdr.inventory.v1alpha1.DeclaredSourceRow",
            inventory::DeclaredSourceRow::KNOWN_TAGS,
        ),
        (
            "grdr.inventory.v1alpha1.InventoryChange",
            inventory::InventoryChange::KNOWN_TAGS,
        ),
        (
            "grdr.inventory.v1alpha1.BomComponent",
            inventory::BomComponent::KNOWN_TAGS,
        ),
        (
            "grdr.inventory.v1alpha1.BomEdge",
            inventory::BomEdge::KNOWN_TAGS,
        ),
        (
            "grdr.inventory.v1alpha1.AgentBom",
            inventory::AgentBom::KNOWN_TAGS,
        ),
        (
            "grdr.feed.v1alpha1.FeedHeader",
            feed::FeedHeader::KNOWN_TAGS,
        ),
        (
            "grdr.feed.v1alpha1.FeedSummaryRecord",
            feed::FeedSummaryRecord::KNOWN_TAGS,
        ),
        ("grdr.feed.v1alpha1.GapRecord", feed::GapRecord::KNOWN_TAGS),
        (
            "grdr.export.v1alpha1.ExportCursor",
            export::ExportCursor::KNOWN_TAGS,
        ),
        (
            "grdr.export.v1alpha1.ExportRecord",
            export::ExportRecord::KNOWN_TAGS,
        ),
        (
            "grdr.decide.v1alpha1.BlockNotice",
            decide::BlockNotice::KNOWN_TAGS,
        ),
        (
            "grdr.decide.v1alpha1.ControlPointCapability",
            decide::ControlPointCapability::KNOWN_TAGS,
        ),
        (
            "grdr.decide.v1alpha1.HelloRequest",
            decide::HelloRequest::KNOWN_TAGS,
        ),
        (
            "grdr.decide.v1alpha1.HelloResponse",
            decide::HelloResponse::KNOWN_TAGS,
        ),
        (
            "grdr.decide.v1alpha1.DecideRequest",
            decide::DecideRequest::KNOWN_TAGS,
        ),
        (
            "grdr.decide.v1alpha1.DecideAck",
            decide::DecideAck::KNOWN_TAGS,
        ),
        (
            "grdr.decide.v1alpha1.DecideResponse",
            decide::DecideResponse::KNOWN_TAGS,
        ),
        (
            "grdr.decide.v1alpha1.ReportRequest",
            decide::ReportRequest::KNOWN_TAGS,
        ),
        (
            "grdr.decide.v1alpha1.ReportResponse",
            decide::ReportResponse::KNOWN_TAGS,
        ),
        (
            "grdr.provider.v1alpha1.GetCapabilitiesRequest",
            provider::GetCapabilitiesRequest::KNOWN_TAGS,
        ),
        (
            "grdr.provider.v1alpha1.GetCapabilitiesResponse",
            provider::GetCapabilitiesResponse::KNOWN_TAGS,
        ),
        (
            "grdr.provider.v1alpha1.EvaluateVerdictRequest",
            provider::EvaluateVerdictRequest::KNOWN_TAGS,
        ),
        (
            "grdr.provider.v1alpha1.EvaluateVerdictResponse",
            provider::EvaluateVerdictResponse::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.HealthCondition",
            local::HealthCondition::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.GetStatusRequest",
            local::GetStatusRequest::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.GetStatusResponse",
            local::GetStatusResponse::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.ExplainRequest",
            local::ExplainRequest::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.ExplainResponse",
            local::ExplainResponse::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.ProposeRequest",
            local::ProposeRequest::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.ProposeResponse",
            local::ProposeResponse::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.LocalQueryRequest",
            local::LocalQueryRequest::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.LocalQueryResponse",
            local::LocalQueryResponse::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.SubscribeRequest",
            local::SubscribeRequest::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.SubscribeResponse",
            local::SubscribeResponse::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.RequestLeaseRequest",
            local::RequestLeaseRequest::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.RequestLeaseResponse",
            local::RequestLeaseResponse::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.OpenRelayRequest",
            local::OpenRelayRequest::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.OpenRelayResponse",
            local::OpenRelayResponse::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.SendFrameRequest",
            local::SendFrameRequest::KNOWN_TAGS,
        ),
        (
            "grdr.local.v1alpha1.SendFrameResponse",
            local::SendFrameResponse::KNOWN_TAGS,
        ),
        (
            "grdr.identity.v1alpha1.ExternalId",
            identity::ExternalId::KNOWN_TAGS,
        ),
        (
            "grdr.identity.v1alpha1.AgentIdentity",
            identity::AgentIdentity::KNOWN_TAGS,
        ),
        (
            "grdr.identity.v1alpha1.LocalAttestation",
            identity::LocalAttestation::KNOWN_TAGS,
        ),
        (
            "grdr.identity.v1alpha1.Ceiling",
            identity::Ceiling::KNOWN_TAGS,
        ),
        (
            "grdr.identity.v1alpha1.Correlation",
            identity::Correlation::KNOWN_TAGS,
        ),
        ("grdr.identity.v1alpha1.Lease", identity::Lease::KNOWN_TAGS),
        (
            "grdr.fleet.v1alpha1.CompatRange",
            fleet::CompatRange::KNOWN_TAGS,
        ),
        ("grdr.fleet.v1alpha1.Schedule", fleet::Schedule::KNOWN_TAGS),
        (
            "grdr.fleet.v1alpha1.Handshake",
            fleet::Handshake::KNOWN_TAGS,
        ),
        (
            "grdr.fleet.v1alpha1.ResponseKeyCertificate",
            fleet::ResponseKeyCertificate::KNOWN_TAGS,
        ),
        (
            "grdr.fleet.v1alpha1.CommandEnvelope",
            fleet::CommandEnvelope::KNOWN_TAGS,
        ),
        (
            "grdr.fleet.v1alpha1.EnrolRequest",
            fleet::EnrolRequest::KNOWN_TAGS,
        ),
        (
            "grdr.fleet.v1alpha1.EnrolResponse",
            fleet::EnrolResponse::KNOWN_TAGS,
        ),
        (
            "grdr.fleet.v1alpha1.CheckInRequest",
            fleet::CheckInRequest::KNOWN_TAGS,
        ),
        (
            "grdr.fleet.v1alpha1.CheckInResponse",
            fleet::CheckInResponse::KNOWN_TAGS,
        ),
        (
            "grdr.fleet.v1alpha1.WaitRequest",
            fleet::WaitRequest::KNOWN_TAGS,
        ),
        (
            "grdr.fleet.v1alpha1.WaitResponse",
            fleet::WaitResponse::KNOWN_TAGS,
        ),
        (
            "grdr.fleet.v1alpha1.PendingCommandsRequest",
            fleet::PendingCommandsRequest::KNOWN_TAGS,
        ),
        (
            "grdr.fleet.v1alpha1.PendingCommandsResponse",
            fleet::PendingCommandsResponse::KNOWN_TAGS,
        ),
        (
            "grdr.fleet.v1alpha1.ReportUpdateRequest",
            fleet::ReportUpdateRequest::KNOWN_TAGS,
        ),
        (
            "grdr.fleet.v1alpha1.ReportUpdateResponse",
            fleet::ReportUpdateResponse::KNOWN_TAGS,
        ),
        ("grdr.ingest.v1alpha1.LaneAck", ingest::LaneAck::KNOWN_TAGS),
        (
            "grdr.ingest.v1alpha1.FlowControl",
            ingest::FlowControl::KNOWN_TAGS,
        ),
        (
            "grdr.ingest.v1alpha1.PushBatchRequest",
            ingest::PushBatchRequest::KNOWN_TAGS,
        ),
        (
            "grdr.ingest.v1alpha1.PushBatchResponse",
            ingest::PushBatchResponse::KNOWN_TAGS,
        ),
        (
            "grdr.bootstrap.v1.HelloRequest",
            bootstrap::HelloRequest::KNOWN_TAGS,
        ),
        (
            "grdr.bootstrap.v1.HelloResponse",
            bootstrap::HelloResponse::KNOWN_TAGS,
        ),
        ("grdr.embed.v1alpha1.Tick", embed::Tick::KNOWN_TAGS),
        ("grdr.embed.v1alpha1.Input", embed::Input::KNOWN_TAGS),
        ("grdr.embed.v1alpha1.Effect", embed::Effect::KNOWN_TAGS),
        (
            "grdr.embed.v1alpha1.Diagnostic",
            embed::Diagnostic::KNOWN_TAGS,
        ),
        ("grdr.embed.v1alpha1.Output", embed::Output::KNOWN_TAGS),
        (
            "grdr.embed.v1alpha1.LoadReport.NotEvaluable",
            embed::load_report::NotEvaluable::KNOWN_TAGS,
        ),
        (
            "grdr.embed.v1alpha1.LoadReport",
            embed::LoadReport::KNOWN_TAGS,
        ),
        (
            "grdr.embed.v1alpha1.EngineState",
            embed::EngineState::KNOWN_TAGS,
        ),
        (
            "grdr.embed.v1alpha1.HostProfile",
            embed::HostProfile::KNOWN_TAGS,
        ),
        (
            "grdr.embed.v1alpha1.ActuatorRequest",
            embed::ActuatorRequest::KNOWN_TAGS,
        ),
        (
            "grdr.embed.v1alpha1.ActuatorResult",
            embed::ActuatorResult::KNOWN_TAGS,
        ),
        (
            "grdr.embed.v1alpha1.LoadBundleRequest",
            embed::LoadBundleRequest::KNOWN_TAGS,
        ),
        (
            "grdr.embed.v1alpha1.LoadBundleResponse",
            embed::LoadBundleResponse::KNOWN_TAGS,
        ),
        (
            "grdr.embed.v1alpha1.StepRequest",
            embed::StepRequest::KNOWN_TAGS,
        ),
        (
            "grdr.embed.v1alpha1.StepResponse",
            embed::StepResponse::KNOWN_TAGS,
        ),
        (
            "grdr.embed.v1alpha1.GetEngineHealthRequest",
            embed::GetEngineHealthRequest::KNOWN_TAGS,
        ),
        (
            "grdr.embed.v1alpha1.GetEngineHealthResponse",
            embed::GetEngineHealthResponse::KNOWN_TAGS,
        ),
    ];

    let mut checked = BTreeSet::new();
    for (name, rust_tags) in expected_canonical {
        ensure(checked.insert(*name), format!("duplicate entry {name}"))?;
        let msg = proto_msgs
            .get(*name)
            .ok_or_else(|| format!("canonical proto message missing from proto.binpb: {name}"))?;
        let mut proto_tag_set = BTreeSet::new();
        for f in &msg.fields {
            let tag = u32::try_from(f.number).map_err(|_| format!("negative tag on {name}"))?;
            proto_tag_set.insert(tag);
        }
        let rust_tag_set: BTreeSet<u32> = rust_tags.iter().copied().collect();
        ensure_eq(
            &proto_tag_set,
            &rust_tag_set,
            &format!("tag parity drift on {name}"),
        )?;
    }

    for full_name in proto_msgs.keys() {
        // Covered by Buffa codegen and `proto_binpb_generated_messages_and_enums_have_buffa_codegen`.
        if (full_name.starts_with("grdr.api.")
            || full_name.starts_with("grdr.operator.v1alpha1.")
            || full_name.starts_with("grdr.common.v1alpha1."))
            && !checked.contains(full_name.as_str())
        {
            continue;
        }
        // Telemetry kit codecs live in `grdr-kit-schema` so the kit does not link engine/verdict types.
        if full_name.starts_with("grdr.kit.") {
            continue;
        }
        ensure(
            checked.contains(full_name.as_str()),
            format!(
                "canonical proto message {full_name} is missing KnownFieldTags parity coverage"
            ),
        )?;
    }

    ensure_eq(
        &ProtoTimestamp::KNOWN_TAGS,
        &&[1u32, 2u32][..],
        "ProtoTimestamp KNOWN_TAGS",
    )?;
    ensure_eq(
        &ProtoDuration::KNOWN_TAGS,
        &&[1u32, 2u32][..],
        "ProtoDuration KNOWN_TAGS",
    )?;
    Ok(())
}

#[test]
fn generated_enum_tables_match_embedded_descriptor() -> Result<(), String> {
    let set = load_embedded_descriptor_set().map_err(|e| e.to_string())?;
    let brand = grdr_schema::brand::embedded().map_err(|e| e.to_string())?;
    let holder = &brand.legal.copyright_holder;
    let expected_rust = grdr_proto::enum_codegen::render_rust_enum_tables(&set, holder)
        .map_err(|e| e.to_string())?;
    let actual_rust = include_str!("../src/common/enum_tables.rs").replace("\r\n", "\n");
    ensure_eq(
        &actual_rust,
        &expected_rust,
        "crates/grdr-proto/src/common/enum_tables.rs drifted from proto.binpb; run `cargo run -p grdr-proto --example gen_enum_tables`",
    )?;

    let expected_ts =
        grdr_proto::enum_codegen::render_ts_enum_tables(&set, holder).map_err(|e| e.to_string())?;
    let actual_ts =
        include_str!("../../../web/packages/api/src/enum_tables.ts").replace("\r\n", "\n");
    ensure_eq(
        &actual_ts,
        &expected_ts,
        "web/packages/api/src/enum_tables.ts drifted from proto.binpb; run `cargo run -p grdr-proto --example gen_enum_tables`",
    )?;

    for table in grdr_proto::common::enum_tables::COMMON_ENUM_TABLES {
        ensure(
            !table.entries.is_empty(),
            format!("generated enum table {} is empty", table.enum_name),
        )?;
        let mut seen_numbers = BTreeSet::new();
        let mut seen_proto = BTreeSet::new();
        let mut seen_wire = BTreeSet::new();
        for entry in table.entries {
            ensure(
                entry.number > 0,
                format!(
                    "{} entry {} must be non-zero",
                    table.enum_name, entry.proto_name
                ),
            )?;
            ensure(
                seen_numbers.insert(entry.number),
                format!("{} duplicate number {}", table.enum_name, entry.number),
            )?;
            ensure(
                seen_proto.insert(entry.proto_name),
                format!(
                    "{} duplicate proto_name {}",
                    table.enum_name, entry.proto_name
                ),
            )?;
            ensure(
                seen_wire.insert(entry.wire_name),
                format!(
                    "{} duplicate wire_name {}",
                    table.enum_name, entry.wire_name
                ),
            )?;
            ensure_eq(
                &table.resolve_filter_value(entry.proto_name),
                &Some(entry),
                &format!("{} resolve_filter_value proto_name", table.enum_name),
            )?;
            ensure_eq(
                &table.resolve_filter_value(entry.wire_name),
                &Some(entry),
                &format!("{} resolve_filter_value wire_name", table.enum_name),
            )?;
        }
        ensure(
            table.resolve_filter_value(table.unspecified_name).is_none(),
            format!(
                "{} must reject unspecified value in filter",
                table.enum_name
            ),
        )?;
        ensure(
            table.resolve_filter_value("UNKNOWN_ENUM_VALUE").is_none(),
            format!("{} must reject unknown value in filter", table.enum_name),
        )?;
    }
    Ok(())
}

fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn push_unknown_varint_field(out: &mut Vec<u8>, field_number: u32, value: u64) {
    push_varint(out, u64::from(field_number) << 3);
    push_varint(out, value);
}

fn push_unknown_bytes_field(out: &mut Vec<u8>, field_number: u32, payload: &[u8]) {
    push_varint(out, (u64::from(field_number) << 3) | 2);
    push_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

#[test]
fn proto3_json_rejects_unknown_fields_and_control_fails_when_lenient() {
    let bad = br#"{"id":"ses_1","bogusField":true}"#;
    let err = decode_proto3_json_slice::<grdr_proto::api::activity::GetSessionRequest>(
        bad,
        ProtoJsonOptions::strict(),
    )
    .expect_err("strict proto3 JSON must reject unknown field");
    assert_eq!(
        err,
        ProtoJsonError::UnknownField {
            message: "grdr.api.activity.v1alpha1.GetSessionRequest".into(),
            field: "bogusField".into(),
        }
    );

    let compat_err = decode_proto3_json_slice::<grdr_proto::api::activity::GetSessionRequest>(
        bad,
        ProtoJsonOptions::server_pre_941_compat(),
    )
    .expect_err("server_pre_941_compat must still reject unknown fields");
    assert!(matches!(compat_err, ProtoJsonError::UnknownField { .. }));

    // Negative control proving toggling off unknown-field rejection allows the bad payload.
    let allowed_when_lenient = decode_proto3_json_slice::<
        grdr_proto::api::activity::GetSessionRequest,
    >(bad, ProtoJsonOptions::client_tolerant());
    assert!(allowed_when_lenient.is_ok());
}

#[test]
fn proto3_json_client_tolerant_decodes_future_fields_and_enum_names() {
    let future = br#"{"title":"t","description":"d","mode":"MODE_FROM_THE_FUTURE","reasonTemplate":"r","newField":{"x":1}}"#;
    assert!(
        decode_proto3_json_slice::<grdr_proto::api::policy::CreateRuleRequest>(
            future,
            ProtoJsonOptions::strict(),
        )
        .is_err()
    );
    let decoded = decode_proto3_json_slice::<grdr_proto::api::policy::CreateRuleRequest>(
        future,
        ProtoJsonOptions::client_tolerant(),
    )
    .expect("client_tolerant must accept unknown fields and enum names");
    assert_eq!(decoded.mode.to_i32(), 0);
    assert_eq!(decoded.title, "t");

    let dup = br#"{"title":"a","title":"b"}"#;
    assert!(matches!(
        decode_proto3_json_slice::<grdr_proto::api::policy::CreateRuleRequest>(
            dup,
            ProtoJsonOptions::client_tolerant(),
        ),
        Err(ProtoJsonError::DuplicateKey { .. })
    ));
    assert!(
        decode_proto3_json_slice::<grdr_proto::api::policy::CreateRuleRequest>(
            b"",
            ProtoJsonOptions::client_tolerant(),
        )
        .is_err()
    );
}

#[test]
fn proto3_json_strict_rejects_wire_name_enums_while_pre_941_compat_translates_them() {
    let legacy_json = br#"{"title":"t","description":"d","mode":"block","reasonTemplate":"r"}"#;
    let strict_err = decode_proto3_json_slice::<grdr_proto::api::policy::CreateRuleRequest>(
        legacy_json,
        ProtoJsonOptions::strict(),
    )
    .expect_err("strict mode must reject lowercase wire enum strings");
    assert_eq!(
        strict_err,
        ProtoJsonError::NonCanonicalEnum {
            enum_type: "grdr.common.v1alpha1.Mode".into(),
            field: "mode".into(),
            value: "block".into(),
        }
    );

    let compat_ok = decode_proto3_json_slice::<grdr_proto::api::policy::CreateRuleRequest>(
        legacy_json,
        ProtoJsonOptions::server_pre_941_compat(),
    )
    .expect("server_pre_941_compat translates legacy wire enums until #941 lands");
    assert_eq!(compat_ok.mode, Mode::Block);

    let canonical_ok = decode_proto3_json_slice::<grdr_proto::api::policy::CreateRuleRequest>(
        br#"{"title":"t","description":"d","mode":"MODE_BLOCK","reasonTemplate":"r"}"#,
        ProtoJsonOptions::strict(),
    )
    .expect("canonical proto enum name must pass strict mode");
    assert_eq!(canonical_ok.mode, Mode::Block);

    let integer_ok = decode_proto3_json_slice::<grdr_proto::api::policy::CreateRuleRequest>(
        br#"{"title":"t","description":"d","mode":4,"reasonTemplate":"r"}"#,
        ProtoJsonOptions::strict(),
    )
    .expect("proto integer enum must pass strict mode");
    assert_eq!(integer_ok.mode, Mode::Block);

    assert_eq!(
        enum_from_wire_or_proto("grdr.common.v1alpha1.Mode", "block"),
        Some(Mode::Block.to_i32())
    );
    assert_eq!(
        enum_from_wire_or_proto("grdr.common.v1alpha1.Mode", "MODE_BLOCK"),
        Some(Mode::Block.to_i32())
    );
    assert_eq!(
        enum_from_wire_exact("grdr.common.v1alpha1.Mode", "MODE_BLOCK"),
        None,
        "wire_exact must reject non-(wire_name) spelling"
    );
    assert_eq!(
        enum_to_wire_name("grdr.common.v1alpha1.Mode", Mode::Block.to_i32()),
        Some("block")
    );
    assert_eq!(
        parse_enum_json::<Verdict>(&serde_json::json!("allow"),),
        Some(Verdict::Allow)
    );
    assert_eq!(
        parse_enum_json::<Verdict>(&serde_json::json!(1),),
        Some(Verdict::Allow)
    );
}

#[test]
fn proto3_json_accepts_both_snake_case_and_lower_camel_case_identically() {
    let camel = decode_proto3_json_slice::<grdr_proto::api::activity::ListSessionsRequest>(
        br#"{"pageSize":25,"pageToken":"tok-9","lens":{"relativeWindow":{"seconds":"3600"},"filter":"verdict = deny"}}"#,
        ProtoJsonOptions::strict(),
    )
    .expect("lowerCamelCase decode");
    let snake = decode_proto3_json_slice::<grdr_proto::api::activity::ListSessionsRequest>(
        br#"{"page_size":25,"page_token":"tok-9","lens":{"relative_window":{"seconds":"3600"},"filter":"verdict = deny"}}"#,
        ProtoJsonOptions::strict(),
    )
    .expect("snake_case decode");
    assert_eq!(camel, snake);

    let approval_camel = decode_proto3_json_slice::<grdr_proto::api::verdict::IngestBatchRequest>(
        br#"{"deviceId":"dev-1","attempts":[{"sessionId":"ses-9","agentName":"claude"}]}"#,
        ProtoJsonOptions::strict(),
    )
    .expect("nested camel decode");
    let approval_snake = decode_proto3_json_slice::<grdr_proto::api::verdict::IngestBatchRequest>(
        br#"{"device_id":"dev-1","attempts":[{"session_id":"ses-9","agent_name":"claude"}]}"#,
        ProtoJsonOptions::strict(),
    )
    .expect("nested snake decode");
    assert_eq!(approval_camel, approval_snake);
}

#[test]
fn proto3_json_rejects_empty_duplicate_keys_and_excess_depth() {
    for empty in [b"".as_slice(), b"   \n\t ".as_slice()] {
        for opts in [
            ProtoJsonOptions::strict(),
            ProtoJsonOptions::server_pre_941_compat(),
            ProtoJsonOptions::client_tolerant(),
        ] {
            let err = decode_proto3_json_slice::<grdr_proto::api::activity::GetSessionRequest>(
                empty, opts,
            );
            assert!(
                matches!(err, Err(ProtoJsonError::MalformedJson(_))),
                "empty JSON must fail under {opts:?}: got {err:?}"
            );
        }
        assert!(matches!(
            validate_json_bytes(empty, 16),
            Err(ProtoJsonError::MalformedJson(_))
        ));
    }

    let top_dup = br#"{"id":"a","id":"b"}"#;
    assert_eq!(
        decode_proto3_json_slice::<grdr_proto::api::activity::GetSessionRequest>(
            top_dup,
            ProtoJsonOptions::strict(),
        ),
        Err(ProtoJsonError::DuplicateKey { key: "id".into() })
    );
    let legacy_dup = br#"{"title":"a","title":"b","mode":"block"}"#;
    assert_eq!(
        decode_proto3_json_slice::<grdr_proto::api::policy::CreateRuleRequest>(
            legacy_dup,
            ProtoJsonOptions::server_pre_941_compat(),
        ),
        Err(ProtoJsonError::DuplicateKey {
            key: "title".into()
        })
    );
    let nested_dup = br#"{"matcher":{"toolNames":["bash"],"toolNames":["read"]}}"#;
    assert_eq!(
        decode_proto3_json_slice::<grdr_proto::api::policy::CreateRuleRequest>(
            nested_dup,
            ProtoJsonOptions::server_pre_941_compat(),
        ),
        Err(ProtoJsonError::DuplicateKey {
            key: "toolNames".into()
        })
    );

    assert_eq!(
        decode_proto3_json_slice::<grdr_proto::api::activity::GetSessionRequest>(
            br#"{}"#,
            ProtoJsonOptions::strict().with_max_depth(0),
        ),
        Err(ProtoJsonError::DepthExceeded(0))
    );
    assert!(
        decode_proto3_json_slice::<grdr_proto::api::activity::GetSessionRequest>(
            br#"{"id":"sess-1"}"#,
            ProtoJsonOptions::strict().with_max_depth(1),
        )
        .is_ok()
    );
    assert_eq!(
        decode_proto3_json_slice::<grdr_proto::api::activity::ListSessionsRequest>(
            br#"{"lens":{"filter":"verdict = deny"}}"#,
            ProtoJsonOptions::strict().with_max_depth(1),
        ),
        Err(ProtoJsonError::DepthExceeded(1))
    );
    assert_eq!(
        decode_proto3_json_slice::<grdr_proto::api::policy::CreateRuleRequest>(
            br#"{"matcher":{"toolNames":["bash"]}}"#,
            ProtoJsonOptions::strict().with_max_depth(2),
        ),
        Err(ProtoJsonError::DepthExceeded(2))
    );

    let depth16 = format!("{{\"a\":{}{} }}", "[".repeat(15), "]".repeat(15));
    assert!(validate_json_bytes(depth16.as_bytes(), 16).is_ok());
    let depth17 = format!("{{\"a\":{}{} }}", "[".repeat(16), "]".repeat(16));
    assert_eq!(
        validate_json_bytes(depth17.as_bytes(), 16),
        Err(ProtoJsonError::DepthExceeded(16))
    );
}

#[test]
fn generated_api_and_operator_messages_preserve_unknown_binary_wire_fields() {
    let api_orig = grdr_proto::api::policy::UpdateRuleRequest {
        id: "rule-7".into(),
        title: Some("Check unknown preservation".into()),
        mode: Some(Mode::Block.into()),
        ..Default::default()
    };
    let mut api_wire = api_orig.encode_to_vec();
    push_unknown_varint_field(&mut api_wire, 777, 12_345);
    push_unknown_bytes_field(&mut api_wire, 778, b"future-api-extension");

    let api_decoded = grdr_proto::api::policy::UpdateRuleRequest::decode_from_slice(&api_wire)
        .expect("decode generated api message with unknown wire fields");
    assert_eq!(api_decoded.id, "rule-7");
    assert_eq!(api_decoded.mode, Some(Mode::Block.into()));
    assert_eq!(api_decoded.__buffa_unknown_fields.len(), 2);
    assert_eq!(api_decoded.encode_to_vec(), api_wire);

    let op_orig = grdr_proto::operator::StageConfigRevisionRequest {
        capture_level: "metadata-only".into(),
        privacy_profile: "standard".into(),
        retention_preset: "default".into(),
        otlp_enabled: true,
        release_channel: "canary".into(),
        summary: "Stage check".into(),
        ..Default::default()
    };
    let mut op_wire = op_orig.encode_to_vec();
    push_unknown_varint_field(&mut op_wire, 888, 99);
    push_unknown_bytes_field(&mut op_wire, 889, b"future-op-extension");

    let op_decoded = grdr_proto::operator::StageConfigRevisionRequest::decode_from_slice(&op_wire)
        .expect("decode generated operator message with unknown wire fields");
    assert_eq!(op_decoded.capture_level, "metadata-only");
    assert!(op_decoded.otlp_enabled);
    assert_eq!(op_decoded.__buffa_unknown_fields.len(), 2);
    assert_eq!(op_decoded.encode_to_vec(), op_wire);
}

/// Cross-realm fields that exist today as (owning field, target type); #1202 removes them and empties this list.
const CROSS_REALM_FIELD_EXCEPTIONS: &[(&str, &str)] = &[
    (
        "grdr.operator.v1alpha1.RequestSupportAccessResponse.grant",
        "grdr.api.tenancy.v1alpha1.SupportGrant",
    ),
    (
        "grdr.operator.v1alpha1.ApproveBreakGlassResponse.grant",
        "grdr.api.tenancy.v1alpha1.SupportGrant",
    ),
    (
        "grdr.operator.v1alpha1.EndSupportAccessResponse.grant",
        "grdr.api.tenancy.v1alpha1.SupportGrant",
    ),
    (
        "grdr.operator.v1alpha1.RevokeBreakGlassResponse.grant",
        "grdr.api.tenancy.v1alpha1.SupportGrant",
    ),
    (
        "grdr.operator.v1alpha1.ListSupportGrantsResponse.grants",
        "grdr.api.tenancy.v1alpha1.SupportGrant",
    ),
    (
        "grdr.operator.v1alpha1.GetOrganisationOverviewResponse.tiles",
        "grdr.api.overview.v1alpha1.InsightTile",
    ),
    (
        "grdr.operator.v1alpha1.GetOrganisationOverviewResponse.setup_steps",
        "grdr.api.overview.v1alpha1.SetupStep",
    ),
    (
        "grdr.operator.v1alpha1.GetDeploymentHealthResponse.health",
        "grdr.api.overview.v1alpha1.GetHealthResponse",
    ),
];

fn realm_of(full_name: &str) -> Option<&'static str> {
    if full_name.starts_with("grdr.api.") {
        Some("api")
    } else if full_name.starts_with("grdr.operator.") {
        Some("operator")
    } else {
        None
    }
}

fn walk_cross_realm_fields(
    owner: &str,
    msg: &MessageDescriptor,
    found: &mut Vec<(String, String)>,
) {
    let owner_realm = realm_of(owner);
    for field in &msg.fields {
        let target = field.type_name.trim_start_matches('.');
        if let (Some(a), Some(b)) = (owner_realm, realm_of(target))
            && a != b
        {
            found.push((format!("{owner}.{}", field.name), target.to_owned()));
        }
    }
    for nested in &msg.nested_messages {
        walk_cross_realm_fields(&format!("{owner}.{}", nested.name), nested, found);
    }
}

#[test]
fn no_message_field_crosses_realms_beyond_the_tracked_exceptions() {
    let set = load_embedded_descriptor_set().expect("embedded descriptor set");
    let mut found = Vec::new();
    for file in &set.files {
        for msg in &file.messages {
            walk_cross_realm_fields(&format!("{}.{}", file.package, msg.name), msg, &mut found);
        }
    }
    let unexpected: Vec<_> = found
        .iter()
        .filter(|(field, target)| {
            !CROSS_REALM_FIELD_EXCEPTIONS.contains(&(field.as_str(), target.as_str()))
        })
        .collect();
    assert!(
        unexpected.is_empty(),
        "fields embed a message of the other realm: {unexpected:?}"
    );
    for (field, target) in CROSS_REALM_FIELD_EXCEPTIONS {
        assert!(
            found.iter().any(|(f, t)| f == field && t == target),
            "stale exception `{field} -> {target}`: remove it from CROSS_REALM_FIELD_EXCEPTIONS"
        );
    }
}

#[test]
fn operator_and_api_realms_stay_disjoint_across_descriptors_and_json() {
    let set = load_embedded_descriptor_set().expect("embedded descriptor set");
    let (common_reg, api_reg, operator_reg) = register_realm_types();
    let mut api_messages = 0usize;
    let mut operator_messages = 0usize;
    let mut api_enums = 0usize;
    let mut operator_enums = 0usize;

    for file in &set.files {
        let mut msgs = BTreeMap::new();
        collect_messages(&file.package, "", &file.messages, &mut msgs);
        let mut enums = BTreeMap::new();
        collect_enums(&file.package, "", &file.enums, &file.messages, &mut enums);

        if file.package.starts_with("grdr.api.") {
            for full_name in msgs.keys() {
                let url = format!("type.googleapis.com/{full_name}");
                assert!(
                    api_reg.json_any_by_url(&url).is_some(),
                    "api TypeRegistry missing `{full_name}`"
                );
                assert!(
                    operator_reg.json_any_by_url(&url).is_none(),
                    "operator TypeRegistry must not contain api message `{full_name}`"
                );
                assert!(
                    common_reg.json_any_by_url(&url).is_none(),
                    "common TypeRegistry must not contain api message `{full_name}`"
                );
                api_messages = api_messages.saturating_add(1);
            }
            api_enums = api_enums.saturating_add(enums.len());
        } else if file.package == "grdr.operator.v1alpha1" {
            for full_name in msgs.keys() {
                let url = format!("type.googleapis.com/{full_name}");
                assert!(
                    operator_reg.json_any_by_url(&url).is_some(),
                    "operator TypeRegistry missing `{full_name}`"
                );
                assert!(
                    api_reg.json_any_by_url(&url).is_none(),
                    "api TypeRegistry must not contain operator message `{full_name}`"
                );
                assert!(
                    common_reg.json_any_by_url(&url).is_none(),
                    "common TypeRegistry must not contain operator message `{full_name}`"
                );
                operator_messages = operator_messages.saturating_add(1);
            }
            operator_enums = operator_enums.saturating_add(enums.len());
        }
    }
    assert!(api_messages > 50 && operator_messages > 20);
    assert!(api_enums > 0 && operator_enums > 0);

    let lib_src =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"))
            .expect("read src/lib.rs");
    let api_mod_section = lib_src
        .split("pub mod api {")
        .nth(1)
        .and_then(|rest| rest.split('}').next())
        .expect("pub mod api block in src/lib.rs");
    assert!(
        !api_mod_section.contains("operator"),
        "grdr_proto::api must never re-export operator realm"
    );
    let op_mod_section = lib_src
        .split("pub mod operator {")
        .nth(1)
        .and_then(|rest| rest.split('}').next())
        .expect("pub mod operator block in src/lib.rs");
    assert!(
        !op_mod_section.contains("api"),
        "grdr_proto::operator must never re-export api realm"
    );

    assert!(
        grdr_proto::operator::GetOperatorStateRequest::FULL_NAME
            .trim_start_matches('.')
            .starts_with("grdr.operator.v1alpha1.")
    );
    for method in served_methods() {
        let is_operator = method.path.starts_with("/grdr.operator.v1alpha1.");
        let is_api = method.path.starts_with("/grdr.api.");
        assert!(
            is_operator ^ is_api,
            "method `{}` crossed realm boundary",
            method.path
        );
    }

    let cross_realm = decode_proto3_json_slice::<grdr_proto::api::overview::GetHealthRequest>(
        br#"{"captureLevel":"metadata-only"}"#,
        ProtoJsonOptions::strict(),
    );
    assert!(matches!(
        cross_realm,
        Err(ProtoJsonError::UnknownField { .. })
    ));
}

#[test]
fn proto3_json_rejects_duplicate_alias_keys_on_oneof_messages() {
    for opts in [
        ProtoJsonOptions::strict(),
        ProtoJsonOptions::server_pre_941_compat(),
        ProtoJsonOptions::client_tolerant(),
    ] {
        let top_k_err = decode_proto3_json_slice::<grdr_proto::api::activity::AggregateEventsRequest>(
            br#"{"topK": 1, "top_k": 500}"#,
            opts,
        );
        assert!(
            matches!(top_k_err, Err(ProtoJsonError::DuplicateKey { .. })),
            "duplicate topK/top_k alias must fail under {opts:?}: got {top_k_err:?}"
        );

        let value_class_err = decode_proto3_json_slice::<grdr_proto::common::MessageArg>(
            br#"{"valueClass": "DATA_CLASS_STRUCTURAL", "value_class": "DATA_CLASS_CONTENT"}"#,
            opts,
        );
        assert!(
            matches!(value_class_err, Err(ProtoJsonError::DuplicateKey { .. })),
            "duplicate valueClass/value_class alias must fail under {opts:?}: got {value_class_err:?}"
        );
    }
}

#[test]
fn proto3_json_rejects_undefined_integer_enums_and_null_root_or_required_enum() {
    for bad_tag in [
        br#"{"title":"t","description":"d","mode":999,"reasonTemplate":"r"}"#.as_slice(),
        br#"{"title":"t","description":"d","mode":-1,"reasonTemplate":"r"}"#.as_slice(),
        br#"{"title":"t","description":"d","mode":999999999999,"reasonTemplate":"r"}"#.as_slice(),
    ] {
        for opts in [
            ProtoJsonOptions::strict(),
            ProtoJsonOptions::server_pre_941_compat(),
        ] {
            let err = decode_proto3_json_slice::<grdr_proto::api::policy::CreateRuleRequest>(
                bad_tag, opts,
            );
            assert!(
                matches!(err, Err(ProtoJsonError::NonCanonicalEnum { .. })),
                "undefined enum integer tag must fail under {opts:?}: got {err:?}"
            );
        }
    }

    let float_enum = br#"{"title":"t","description":"d","mode":1.5,"reasonTemplate":"r"}"#;
    assert!(matches!(
        decode_proto3_json_slice::<grdr_proto::api::policy::CreateRuleRequest>(
            float_enum,
            ProtoJsonOptions::strict(),
        ),
        Err(ProtoJsonError::InvalidShape { .. })
    ));

    let tolerant_unknown_int =
        decode_proto3_json_slice::<grdr_proto::api::policy::CreateRuleRequest>(
            br#"{"title":"t","description":"d","mode":999,"reasonTemplate":"r"}"#,
            ProtoJsonOptions::client_tolerant(),
        )
        .expect("client_tolerant must preserve open numeric enum tags");
    assert_eq!(tolerant_unknown_int.mode.to_i32(), 999);

    for opts in [
        ProtoJsonOptions::strict(),
        ProtoJsonOptions::server_pre_941_compat(),
        ProtoJsonOptions::client_tolerant(),
    ] {
        let null_root =
            decode_proto3_json_slice::<grdr_proto::api::activity::GetSessionRequest>(b"null", opts);
        assert!(
            matches!(null_root, Err(ProtoJsonError::InvalidShape { .. })),
            "root null must fail under {opts:?}: got {null_root:?}"
        );
    }

    let null_required_enum = decode_proto3_json_slice::<grdr_proto::api::policy::CreateRuleRequest>(
        br#"{"title":"t","description":"d","mode":null,"reasonTemplate":"r"}"#,
        ProtoJsonOptions::strict(),
    );
    assert!(
        matches!(null_required_enum, Err(ProtoJsonError::InvalidShape { .. })),
        "null on non-optional enum field must fail under strict(): got {null_required_enum:?}"
    );

    let null_optional_enum =
        decode_proto3_json_slice::<grdr_proto::api::policy::UpdateRuleRequest>(
            br#"{"id":"rule-1","mode":null}"#,
            ProtoJsonOptions::strict(),
        )
        .expect("null on optional enum field means unset in proto3 JSON");
    assert!(null_optional_enum.mode.is_none());
}
