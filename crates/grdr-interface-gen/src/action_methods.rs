// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The RPC methods an `rpc` action or a flow may call, with the options the confirmation,
//! audit and permission of the action come from (design/27 section 15.4). Read from the
//! committed proto descriptor set, so the registry and the API cannot drift.

use std::collections::BTreeMap;

use grdr_proto::descriptor::{
    DescriptorSet, FileDescriptor, load_embedded_descriptor_set, read_string_option,
    read_varint_option,
};

use crate::model::GenError;

const OPTIONS_PACKAGE: &str = "grdr.common.v1alpha1";
const METHOD_OPTIONS: &str = ".google.protobuf.MethodOptions";
const PROTO_FILE: &str = "contracts/proto";
const CONSOLE_PACKAGE_PREFIX: &str = "grdr.api.";
const OPERATOR_PACKAGE_PREFIX: &str = "grdr.operator.";

/// Which realm serves a method, from its package (D-70).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethodRealm {
    Console,
    Operator,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MethodInfo {
    pub realm: MethodRealm,
    pub permission: Option<String>,
    pub audit: Option<String>,
    pub rate_class: Option<String>,
    pub confirm: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MethodCatalogue {
    methods: BTreeMap<String, MethodInfo>,
}

struct OptionTags {
    permission: i32,
    audit: i32,
    rate_class: i32,
    confirm: i32,
}

impl MethodCatalogue {
    /// Every method of the embedded descriptor set, keyed `package.Service/Method`.
    pub fn embedded() -> Result<Self, GenError> {
        let set =
            load_embedded_descriptor_set().map_err(|e| fail(format!("descriptor set: {e}")))?;
        Self::from_set(&set)
    }

    pub fn from_set(set: &DescriptorSet) -> Result<Self, GenError> {
        let options = set
            .files
            .iter()
            .find(|f| f.package == OPTIONS_PACKAGE && !f.extensions.is_empty())
            .ok_or_else(|| {
                fail(format!(
                    "no file of package {OPTIONS_PACKAGE} declares options"
                ))
            })?;
        let tags = option_tags(options)?;
        let audit_names = enum_names(options, "AuditClass", "AUDIT_CLASS_");
        let rate_names = enum_names(options, "RateClass", "RATE_CLASS_");
        let confirm_names = enum_names(options, "ConfirmClass", "CONFIRM_CLASS_");
        let mut methods = BTreeMap::new();
        for file in &set.files {
            for service in &file.services {
                for method in &service.methods {
                    let raw = &method.raw_options;
                    let varint = |tag: i32,
                                  names: &BTreeMap<i32, String>|
                     -> Result<Option<String>, GenError> {
                        let value =
                            read_varint_option(raw, tag).map_err(|e| fail(e.to_string()))?;
                        Ok(value
                            .and_then(|v| i32::try_from(v).ok())
                            .and_then(|n| names.get(&n).cloned()))
                    };
                    let key = format!("{}.{}/{}", file.package, service.name, method.name);
                    methods.insert(
                        key,
                        MethodInfo {
                            realm: realm_of(&file.package),
                            permission: read_string_option(raw, tags.permission)
                                .map_err(|e| fail(e.to_string()))?,
                            audit: varint(tags.audit, &audit_names)?,
                            rate_class: varint(tags.rate_class, &rate_names)?,
                            confirm: varint(tags.confirm, &confirm_names)?,
                        },
                    );
                }
            }
        }
        Ok(Self { methods })
    }

    pub fn get(&self, method: &str) -> Option<&MethodInfo> {
        self.methods.get(method)
    }
}

impl MethodInfo {
    /// The method needs more than a plain click: critical rate or audit class, or a
    /// confirmation of `typed`, `propose` or `quorum`. Such a method is reached through a flow.
    pub fn is_high_stakes(&self) -> bool {
        self.rate_class.as_deref() == Some("critical")
            || self.audit.as_deref() == Some("critical_mutation")
            || matches!(
                self.confirm.as_deref(),
                Some("typed" | "propose" | "quorum")
            )
    }
}

fn fail(detail: String) -> GenError {
    GenError::Validation {
        file: PROTO_FILE.to_owned(),
        detail,
    }
}

fn realm_of(package: &str) -> MethodRealm {
    if package.starts_with(OPERATOR_PACKAGE_PREFIX) {
        MethodRealm::Operator
    } else if package.starts_with(CONSOLE_PACKAGE_PREFIX) {
        MethodRealm::Console
    } else {
        MethodRealm::Other
    }
}

fn option_tags(options: &FileDescriptor) -> Result<OptionTags, GenError> {
    let tag = |name: &str| {
        options
            .extensions
            .iter()
            .find(|e| e.extendee == METHOD_OPTIONS && e.name == name)
            .map(|e| e.number)
            .ok_or_else(|| {
                fail(format!(
                    "method option '{name}' is not declared in {OPTIONS_PACKAGE}"
                ))
            })
    };
    Ok(OptionTags {
        permission: tag("permission")?,
        audit: tag("audit")?,
        rate_class: tag("rate_class")?,
        confirm: tag("confirm")?,
    })
}

/// Number to lower-case word of an options enum, with the value-name prefix removed.
fn enum_names(options: &FileDescriptor, enum_name: &str, prefix: &str) -> BTreeMap<i32, String> {
    options
        .enums
        .iter()
        .filter(|e| e.name == enum_name)
        .flat_map(|e| e.values.iter())
        .filter_map(|v| {
            v.name
                .strip_prefix(prefix)
                .map(|rest| (v.number, rest.to_ascii_lowercase()))
        })
        .collect()
}
