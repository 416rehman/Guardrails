// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Versioned mapping manifests and the one mapper that reads them (design/04 section 14,
//! design/26). A manifest is data under `crates/grdr-schema/mappings/<dialect>/<version>.yaml`;
//! this module parses and validates it with no link to export sinks or decision types, so a
//! vendor can load a manifest and map kit events without the rest of the platform.

mod embedded;
mod error;
mod kit_map;
mod kit_source;
mod kit_types;
mod kit_validate;
mod manifest;
mod ocsf_tables;
mod path;
mod time;

pub use embedded::{embedded_manifests, find_manifest};
pub use error::MappingError;
pub use kit_map::map_kit_event;
pub use kit_source::{KitPath, KitSource, Transform};
pub use kit_types::{KitBindings, KitCondition, KitEventMapping, KitMapping, KitVariant};
pub use kit_validate::kit_payload_arms;
pub use manifest::{MANIFEST_SCHEMA, MappingManifest, MappingSchemaRef};
pub use ocsf_tables::{
    LITERAL_PREFIX, OcsfActivity, OcsfClass, OcsfRoute, OcsfTables, ResolvedRoute, VerdictOutcome,
};
pub use path::insert_dotted_value;
