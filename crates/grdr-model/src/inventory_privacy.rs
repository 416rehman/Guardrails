// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The one privacy rule set for an endpoint's inventory report, read from
//! `packs/lists/inventory-privacy.yaml`. The endpoint applies it before it sends a report and the
//! server applies it again on ingest (`P8`, `D-10`, `D-51`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use grdr_schema::DataClass;
use grdr_schema::registry::find_field;

use crate::location::{LocationRules, LocationTokens};
use crate::secret_markers::{SecretMarkerPack, default_secret_markers};
use crate::yaml::{YamlValue, parse_yaml};

const EMBEDDED_INVENTORY_PRIVACY_YAML: &str =
    include_str!("../../../packs/lists/inventory-privacy.yaml");

const INVENTORY_PRIVACY_FORMAT: &str = "grdr.inventory-privacy.v1";
const MAX_DIGEST_CHARS: usize = 64;
const MIN_DIGEST_CHARS: usize = 8;
const MAX_RELATIVE_CHARS_BOUND: usize = 4_096;
const MAX_LIST_ENTRIES: usize = 64;
pub const CODE_INVENTORY_PRIVACY: &str = "GRDR-MODEL-0005";
const KNOWN_KEYS: &[&str] = &[
    "format",
    "pack_id",
    "location",
    "home_folder_markers",
    "location_fields",
    "person_fields",
];
const KNOWN_LOCATION_KEYS: &[&str] = &[
    "tokens",
    "workspace_digest_chars",
    "max_relative_chars",
    "system_prefixes",
];
const KNOWN_TOKEN_KEYS: &[&str] = &["user_home", "workspace", "managed", "system"];

static DEFAULT_INVENTORY_PRIVACY: OnceLock<
    Result<InventoryPrivacy<'static>, InventoryPrivacyError>,
> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("GRDR-MODEL-0005: inventory privacy list rejected: {0}")]
pub struct InventoryPrivacyError(pub String);

/// What an inventory report is checked against: where a location may point, which fields hold
/// one, which fields name a person, and the secret recognisers every other field is read with.
#[derive(Debug, Clone)]
pub struct InventoryPrivacy<'s> {
    locations: LocationRules,
    home_folder_markers: Vec<String>,
    location_fields: BTreeSet<String>,
    person_fields: BTreeSet<String>,
    secrets: &'s SecretMarkerPack,
}

impl InventoryPrivacyError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        CODE_INVENTORY_PRIVACY
    }
}

impl<'s> InventoryPrivacy<'s> {
    pub fn from_list(
        yaml: &str,
        secrets: &'s SecretMarkerPack,
    ) -> Result<Self, InventoryPrivacyError> {
        let doc = parse_yaml(yaml).map_err(|e| list_err(&e))?;
        let map = doc
            .as_map()
            .ok_or_else(|| list_err("the list must be a mapping"))?;
        reject_unknown_keys(map, KNOWN_KEYS)?;
        let format = required_str(map, "format")?;
        if format != INVENTORY_PRIVACY_FORMAT {
            return Err(list_err(&format!("unexpected format `{format}`")));
        }
        required_str(map, "pack_id")?;
        let location = map
            .get("location")
            .and_then(YamlValue::as_map)
            .ok_or_else(|| list_err("`location` must be a mapping"))?;
        reject_unknown_keys(location, KNOWN_LOCATION_KEYS)?;
        Ok(Self {
            locations: read_location_rules(location)?,
            home_folder_markers: marker_list(map, "home_folder_markers")?,
            location_fields: field_list(map, "location_fields", DataClass::Content)?,
            person_fields: field_list(map, "person_fields", DataClass::Identifier)?,
            secrets,
        })
    }

    #[must_use]
    pub fn locations(&self) -> &LocationRules {
        &self.locations
    }

    pub(crate) fn secrets(&self) -> &SecretMarkerPack {
        self.secrets
    }

    pub(crate) fn names_home_folder(&self, text: &str) -> bool {
        let lower = text.replace('\\', "/").to_lowercase();
        self.home_folder_markers
            .iter()
            .any(|marker| lower.contains(marker.as_str()))
    }

    pub(crate) fn is_location_field(&self, path: &str) -> bool {
        self.location_fields.contains(path)
    }

    pub(crate) fn is_person_field(&self, path: &str) -> bool {
        self.person_fields.contains(path)
    }
}

/// The shipped list with the product's secret recognisers. An `Err` means a report cannot be
/// told apart from a private one, and a caller must send no inventory.
pub fn default_inventory_privacy()
-> Result<&'static InventoryPrivacy<'static>, InventoryPrivacyError> {
    DEFAULT_INVENTORY_PRIVACY
        .get_or_init(|| {
            let secrets = default_secret_markers().map_err(|e| InventoryPrivacyError(e.0))?;
            InventoryPrivacy::from_list(EMBEDDED_INVENTORY_PRIVACY_YAML, secrets)
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn list_err(detail: &str) -> InventoryPrivacyError {
    InventoryPrivacyError(detail.to_owned())
}

fn reject_unknown_keys(
    map: &BTreeMap<String, YamlValue>,
    known: &[&str],
) -> Result<(), InventoryPrivacyError> {
    match map.keys().find(|k| !known.contains(&k.as_str())) {
        Some(unknown) => Err(list_err(&format!("unknown key `{unknown}`"))),
        None => Ok(()),
    }
}

fn required_str<'a>(
    map: &'a BTreeMap<String, YamlValue>,
    key: &str,
) -> Result<&'a str, InventoryPrivacyError> {
    map.get(key)
        .and_then(YamlValue::as_str)
        .ok_or_else(|| list_err(&format!("`{key}` must be a string")))
}

fn bounded_count(
    map: &BTreeMap<String, YamlValue>,
    key: &str,
    range: std::ops::RangeInclusive<usize>,
) -> Result<usize, InventoryPrivacyError> {
    map.get(key)
        .and_then(YamlValue::as_i64)
        .and_then(|v| usize::try_from(v).ok())
        .filter(|v| range.contains(v))
        .ok_or_else(|| {
            list_err(&format!(
                "`{key}` must be a whole number from {} to {}",
                range.start(),
                range.end()
            ))
        })
}

fn string_list(
    map: &BTreeMap<String, YamlValue>,
    key: &str,
) -> Result<Vec<String>, InventoryPrivacyError> {
    let items = map
        .get(key)
        .and_then(YamlValue::as_seq)
        .ok_or_else(|| list_err(&format!("`{key}` must be a list")))?;
    if items.is_empty() || items.len() > MAX_LIST_ENTRIES {
        return Err(list_err(&format!(
            "`{key}` must hold 1 to {MAX_LIST_ENTRIES} entries"
        )));
    }
    items
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| list_err(&format!("`{key}` entries must be strings")))
        })
        .collect()
}

fn marker_list(
    map: &BTreeMap<String, YamlValue>,
    key: &str,
) -> Result<Vec<String>, InventoryPrivacyError> {
    let markers: Vec<String> = string_list(map, key)?
        .into_iter()
        .map(|marker| marker.to_lowercase())
        .collect();
    if markers.iter().any(String::is_empty) {
        return Err(list_err(&format!("`{key}` holds an empty entry")));
    }
    Ok(markers)
}

fn read_location_rules(
    location: &BTreeMap<String, YamlValue>,
) -> Result<LocationRules, InventoryPrivacyError> {
    let tokens = location
        .get("tokens")
        .and_then(YamlValue::as_map)
        .ok_or_else(|| list_err("`tokens` must be a mapping"))?;
    reject_unknown_keys(tokens, KNOWN_TOKEN_KEYS)?;
    let tokens = LocationTokens {
        user_home: token(tokens, "user_home")?,
        workspace: token(tokens, "workspace")?,
        managed: token(tokens, "managed")?,
        system: token(tokens, "system")?,
    };
    let distinct: BTreeSet<&str> = [
        &tokens.user_home,
        &tokens.workspace,
        &tokens.managed,
        &tokens.system,
    ]
    .into_iter()
    .map(String::as_str)
    .collect();
    if distinct.len() != KNOWN_TOKEN_KEYS.len() {
        return Err(list_err("location tokens must differ"));
    }
    let mut system_prefixes = Vec::new();
    for prefix in string_list(location, "system_prefixes")? {
        let lower = prefix.to_lowercase();
        if lower.is_empty() || lower.contains('/') || system_prefixes.contains(&lower) {
            return Err(list_err(&format!("system prefix `{prefix}` is not usable")));
        }
        system_prefixes.push(lower);
    }
    Ok(LocationRules {
        tokens,
        digest_chars: bounded_count(
            location,
            "workspace_digest_chars",
            MIN_DIGEST_CHARS..=MAX_DIGEST_CHARS,
        )?,
        max_relative_chars: bounded_count(
            location,
            "max_relative_chars",
            1..=MAX_RELATIVE_CHARS_BOUND,
        )?,
        system_prefixes,
    })
}

fn token(tokens: &BTreeMap<String, YamlValue>, key: &str) -> Result<String, InventoryPrivacyError> {
    let value = required_str(tokens, key)?;
    if value.is_empty() || value.contains('/') || value.chars().any(char::is_whitespace) {
        return Err(list_err(&format!("token `{key}` is not usable")));
    }
    Ok(value.to_owned())
}

fn field_list(
    map: &BTreeMap<String, YamlValue>,
    key: &str,
    class: DataClass,
) -> Result<BTreeSet<String>, InventoryPrivacyError> {
    let mut out = BTreeSet::new();
    for path in string_list(map, key)? {
        let registered = find_field(&path)
            .ok_or_else(|| list_err(&format!("`{key}` names unknown field `{path}`")))?;
        if registered.data_class != class {
            return Err(list_err(&format!(
                "`{key}` entry `{path}` is not a {class:?} field"
            )));
        }
        if !out.insert(path.clone()) {
            return Err(list_err(&format!("`{key}` entry `{path}` is listed twice")));
        }
    }
    Ok(out)
}
