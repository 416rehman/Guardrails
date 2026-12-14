// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

pub mod activity;
pub mod aip_filter;
pub mod api;
pub mod api_sessions;
pub mod artifacts;
pub mod browser;
mod catalogue_generated;
pub mod connect;
pub mod domain;
pub mod enrolment;
pub mod enrolment_join;
pub mod enrolment_seal;
pub mod error;
pub mod eval;
mod eval_rules;
pub mod identity;
pub mod install_profile;
pub mod key_purpose;
pub mod log_safe;
pub mod policy;
mod policy_audit;
pub mod proto_conv;
pub mod query_catalog;
pub mod query_ir;
pub mod signing;
mod trace;
pub mod update;

pub use grdr_schema::{
    AuditLane, CommitmentClass, ContentKind, DataClass as CanonicalDataClass, FiveWayCommitments,
    capture as capture_schema,
};

pub use api::*;
pub use artifacts::*;
pub use browser::*;
pub use connect::*;
pub use domain::*;
pub use error::*;
pub use identity::*;
pub use install_profile::UnknownInstallProfile;
pub use key_purpose::*;
pub use log_safe::*;
pub use policy::*;
pub use query_catalog::*;
pub use query_ir::*;
pub use signing::*;
pub use trace::{is_target_fingerprint, receipt_target_fingerprint};
pub use update::{
    UnknownUpdateAuthority, UnknownUpdateOutcome, UpdateAttemptOutcome, UpdateAuthority,
    UpdateReport,
};
