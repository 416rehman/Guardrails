// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

pub mod activity;
pub mod aip_filter;
#[cfg(feature = "runtime")]
pub mod api;
#[cfg(feature = "runtime")]
pub mod api_sessions;
#[cfg(feature = "runtime")]
pub mod artifacts;
#[cfg(feature = "runtime")]
pub mod browser;
#[cfg(feature = "runtime")]
pub mod capture_filter;
#[cfg(feature = "runtime")]
mod capture_filter_index;
#[cfg(feature = "runtime")]
mod capture_filter_walk;
#[cfg(feature = "runtime")]
mod catalogue_generated;
#[cfg(feature = "runtime")]
pub mod connect;
#[cfg(feature = "runtime")]
pub mod content_recognisers;
#[cfg(feature = "runtime")]
pub mod decode;
#[cfg(feature = "runtime")]
mod decode_embedded;
#[cfg(feature = "runtime")]
pub mod decode_layers;
#[cfg(feature = "runtime")]
pub mod decode_limits;
#[cfg(feature = "runtime")]
pub mod deflate;
#[cfg(feature = "runtime")]
pub mod discovery_probe;
#[cfg(feature = "runtime")]
pub mod domain;
#[cfg(feature = "runtime")]
pub mod enrolment;
#[cfg(feature = "runtime")]
pub mod enrolment_join;
#[cfg(feature = "runtime")]
pub mod enrolment_seal;
pub mod error;
#[cfg(feature = "runtime")]
pub mod eval;
#[cfg(feature = "runtime")]
mod eval_rules;
#[cfg(feature = "runtime")]
mod huffman;
#[cfg(feature = "runtime")]
pub mod identity;
#[cfg(feature = "runtime")]
pub mod install_profile;
#[cfg(feature = "runtime")]
pub mod inventory_delta;
#[cfg(feature = "runtime")]
pub mod inventory_privacy;
#[cfg(feature = "runtime")]
pub mod inventory_screen;
#[cfg(feature = "runtime")]
pub mod inventory_summary;
#[cfg(feature = "runtime")]
pub mod key_purpose;
#[cfg(feature = "runtime")]
pub mod location;
#[cfg(feature = "runtime")]
pub mod log_safe;
#[cfg(feature = "runtime")]
pub mod mcp_facts;
#[cfg(feature = "runtime")]
pub mod org_intel;
#[cfg(feature = "runtime")]
pub mod policy;
#[cfg(feature = "runtime")]
mod policy_audit;
#[cfg(feature = "runtime")]
mod policy_floor;
#[cfg(feature = "runtime")]
pub mod proto_conv;
#[cfg(feature = "runtime")]
pub mod query_catalog;
#[cfg(feature = "runtime")]
pub mod query_ir;
#[cfg(feature = "runtime")]
pub mod redaction;
#[cfg(feature = "runtime")]
pub mod secret_markers;
#[cfg(feature = "runtime")]
mod secret_spans;
#[cfg(feature = "runtime")]
pub mod session_limits;
#[cfg(feature = "runtime")]
pub mod signing;
#[cfg(feature = "runtime")]
mod trace;
#[cfg(feature = "runtime")]
pub mod update;
#[cfg(feature = "runtime")]
pub mod yaml;
#[cfg(feature = "runtime")]
mod yaml_scalar;

#[cfg(test)]
#[cfg(feature = "runtime")]
mod capture_filter_tests;
#[cfg(test)]
#[cfg(feature = "runtime")]
mod inventory_privacy_tests;
#[cfg(test)]
#[cfg(feature = "runtime")]
mod location_tests;
#[cfg(test)]
#[cfg(feature = "runtime")]
mod secret_markers_tests;

pub use grdr_proto::canonical::common_types::ProtoTimestamp;
pub use grdr_proto::canonical::finding::{Suppression, SuppressionScope};
pub use grdr_schema::{
    AuditLane, CommitmentClass, ContentKind, DataClass as CanonicalDataClass, FiveWayCommitments,
    capture as capture_schema,
};

#[cfg(feature = "runtime")]
pub use api::*;
#[cfg(feature = "runtime")]
pub use artifacts::*;
#[cfg(feature = "runtime")]
pub use browser::*;
#[cfg(feature = "runtime")]
pub use capture_filter::{
    CODE_CAPTURE_KEY_REQUIRED, CODE_CAPTURE_UNCLASSIFIED, CaptureError, CaptureKeys,
    CaptureOutcome, apply_capture, apply_capture_with_pack,
};
#[cfg(feature = "runtime")]
pub use connect::*;
#[cfg(feature = "runtime")]
pub use domain::*;
pub use error::*;
#[cfg(feature = "runtime")]
pub use identity::*;
#[cfg(feature = "runtime")]
pub use install_profile::UnknownInstallProfile;
#[cfg(feature = "runtime")]
pub use inventory_delta::{
    DigestMismatch, Inventory, InventoryDelta, InventoryIndex, is_valid_sha256_hex,
};
#[cfg(feature = "runtime")]
pub use inventory_privacy::{
    CODE_INVENTORY_PRIVACY, InventoryPrivacy, InventoryPrivacyError, default_inventory_privacy,
};
#[cfg(feature = "runtime")]
pub use inventory_screen::{ScreenedCheckin, WithheldField, WithheldReason};
#[cfg(feature = "runtime")]
pub use inventory_summary::{AgentKindCount, AgentProtection, InventorySummary};
#[cfg(feature = "runtime")]
pub use key_purpose::*;
#[cfg(feature = "runtime")]
pub use location::{Location, LocationRoots, LocationRules};
#[cfg(feature = "runtime")]
pub use log_safe::*;
#[cfg(feature = "runtime")]
pub use mcp_facts::{
    MAX_MCP_ATTR_BYTES, McpAttemptFacts, McpFactsError, McpServerIdError, McpTransport,
    canonicalize_mcp_server_id, has_url_userinfo, target_matches_server_id,
};
#[cfg(feature = "runtime")]
pub use org_intel::*;
#[cfg(feature = "runtime")]
pub use policy::*;
#[cfg(feature = "runtime")]
pub use policy_floor::FloorPattern;
#[cfg(feature = "runtime")]
pub use query_catalog::*;
#[cfg(feature = "runtime")]
pub use query_ir::*;
#[cfg(feature = "runtime")]
pub use redaction::{
    RedactionPolicy, export_field_max_chars, redact_untrusted_text, redact_untrusted_text_with,
    redact_with_loaded_markers, strip_control_and_bidi, withheld_classes_for_capture_level,
};
#[cfg(feature = "runtime")]
pub use secret_markers::{
    CODE_SECRET_MARKERS, SecretMarkerError, SecretMarkerPack, SecretSpans, default_secret_markers,
};
#[cfg(feature = "runtime")]
pub use session_limits::session_join_limits;
#[cfg(feature = "runtime")]
pub use signing::*;
#[cfg(feature = "runtime")]
pub use trace::{is_target_fingerprint, receipt_target_fingerprint};
#[cfg(feature = "runtime")]
pub use update::{
    UnknownUpdateAuthority, UnknownUpdateOutcome, UpdateAttemptOutcome, UpdateAuthority,
    UpdateReport,
};
