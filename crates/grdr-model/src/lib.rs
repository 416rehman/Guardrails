// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

pub mod activity;
pub mod aip_filter;
pub mod api;
pub mod api_sessions;
pub mod artifacts;
pub mod browser;
pub mod capture_filter;
mod capture_filter_index;
mod capture_filter_walk;
mod catalogue_generated;
pub mod connect;
pub mod content_recognisers;
pub mod decode;
pub mod decode_layers;
pub mod decode_limits;
pub mod deflate;
pub mod domain;
pub mod enrolment;
pub mod enrolment_join;
pub mod enrolment_seal;
pub mod error;
pub mod eval;
mod eval_rules;
mod huffman;
pub mod identity;
pub mod install_profile;
pub mod inventory_privacy;
pub mod inventory_screen;
pub mod key_purpose;
pub mod location;
pub mod log_safe;
pub mod policy;
mod policy_audit;
pub mod proto_conv;
pub mod query_catalog;
pub mod query_ir;
pub mod redaction;
pub mod secret_markers;
mod secret_spans;
pub mod session_join;
pub mod signing;
mod trace;
pub mod update;
pub mod yaml;
mod yaml_scalar;

#[cfg(test)]
mod capture_filter_tests;
#[cfg(test)]
mod inventory_privacy_tests;
#[cfg(test)]
mod location_tests;
#[cfg(test)]
mod secret_markers_tests;

pub use grdr_schema::{
    AuditLane, CommitmentClass, ContentKind, DataClass as CanonicalDataClass, FiveWayCommitments,
    capture as capture_schema,
};

pub use api::*;
pub use artifacts::*;
pub use browser::*;
pub use capture_filter::{
    CODE_CAPTURE_KEY_REQUIRED, CODE_CAPTURE_UNCLASSIFIED, CaptureError, CaptureKeys,
    CaptureOutcome, apply_capture, apply_capture_with_pack,
};
pub use connect::*;
pub use domain::*;
pub use error::*;
pub use identity::*;
pub use install_profile::UnknownInstallProfile;
pub use inventory_privacy::{
    CODE_INVENTORY_PRIVACY, InventoryPrivacy, InventoryPrivacyError, default_inventory_privacy,
};
pub use inventory_screen::{ScreenedCheckin, WithheldField, WithheldReason};
pub use key_purpose::*;
pub use location::{Location, LocationRoots, LocationRules};
pub use log_safe::*;
pub use policy::*;
pub use query_catalog::*;
pub use query_ir::*;
pub use redaction::{
    RedactionPolicy, export_field_max_chars, redact_untrusted_text, redact_untrusted_text_with,
    redact_with_loaded_markers, strip_control_and_bidi, withheld_classes_for_capture_level,
};
pub use secret_markers::{
    CODE_SECRET_MARKERS, SecretMarkerError, SecretMarkerPack, SecretSpans, default_secret_markers,
};
pub use signing::*;
pub use trace::{is_target_fingerprint, receipt_target_fingerprint};
pub use update::{
    UnknownUpdateAuthority, UnknownUpdateOutcome, UpdateAttemptOutcome, UpdateAuthority,
    UpdateReport,
};
