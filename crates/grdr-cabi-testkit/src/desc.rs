// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Descriptor types for C-ABI surface definitions.

pub const SCHEMA: &str = "grdr.abi.v1alpha1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstDesc {
    pub name: &'static str,
    pub value: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantDesc {
    pub name: &'static str,
    pub value: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumDesc {
    pub name: &'static str,
    pub repr: &'static str,
    pub variants: Vec<VariantDesc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDesc {
    pub name: &'static str,
    pub rust_type: &'static str,
    pub offset: usize,
    pub size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructDesc {
    pub name: &'static str,
    pub size: usize,
    pub align: usize,
    pub fields: Vec<FieldDesc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuncDesc {
    pub name: &'static str,
    pub returns: &'static str,
    pub params: Vec<(&'static str, &'static str)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Abi {
    pub crate_name: &'static str,
    pub header_file: &'static str,
    pub guard: &'static str,
    pub constants: Vec<ConstDesc>,
    pub enums: Vec<EnumDesc>,
    /// Types the caller only holds by pointer; the header declares them incomplete.
    pub opaque_types: Vec<&'static str>,
    pub structs: Vec<StructDesc>,
    pub functions: Vec<FuncDesc>,
}
