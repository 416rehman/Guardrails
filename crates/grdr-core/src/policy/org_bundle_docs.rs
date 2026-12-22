// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The repository layout of an organisation's policy (design 23 section 7) as typed documents:
//! `grdr.toml`, `layers/organisation.settings.toml` and `packs/<pack>/pack.toml` with its
//! `rules/<rule>.cedar` files.

use std::collections::{BTreeMap, BTreeSet};

use grdr_crypto::{domain_sha256_hex, sha256_hex};
use grdr_model::{ActionClass, ApprovalGrade, Mode, PolicyPack, PolicyRule, RuleMatch};
use serde::{Deserialize, Serialize};

use super::org_bundle::{
    OrgBundleError, PATH_LAYER_SETTINGS, PATH_REPO_CONFIG, PolicyTree, REPO_SCHEMA_VERSION,
};
use super::org_bundle_toml::{parse, render};

const PACKS_DIR: &str = "packs";
const PACK_FILE: &str = "pack.toml";
const RULES_DIR: &str = "rules";
const RULE_EXTENSION: &str = ".cedar";
const PACK_DIGEST_DOMAIN: &str = "grdr.org-policy.pack-tree.v1";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RepoConfig {
    pub schema_version: String,
    pub organisation_id: String,
    pub revision: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackPin {
    id: String,
    version: String,
    sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSetting {
    pack_id: String,
    id: String,
    mode: Mode,
    min_grade: ApprovalGrade,
    enabled: bool,
    locked: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LayerSettings {
    #[serde(default)]
    packs: Vec<PackPin>,
    #[serde(default)]
    rules: Vec<RuleSetting>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleEntry {
    id: String,
    title: String,
    description: String,
    reason_template: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cedar: Option<String>,
    #[serde(default)]
    action_classes: Vec<ActionClass>,
    #[serde(default)]
    target_prefixes: Vec<String>,
    #[serde(default)]
    target_contains: Vec<String>,
    #[serde(default)]
    agents: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackFile {
    id: String,
    name: String,
    description: String,
    version: String,
    channel: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    declared_reads: BTreeSet<String>,
    #[serde(default)]
    rules: Vec<RuleEntry>,
}

pub(super) fn is_content_path(path: &str) -> bool {
    path == PATH_REPO_CONFIG || path == PATH_LAYER_SETTINGS || path.starts_with("packs/")
}

pub(super) fn render_content(
    organisation_id: &str,
    revision: u64,
    packs: &[PolicyPack],
) -> Result<PolicyTree, OrgBundleError> {
    check_id("organisation id", organisation_id)?;
    let mut files = PolicyTree::new();
    let mut layer = LayerSettings::default();
    let mut seen = BTreeSet::new();
    for pack in packs {
        if !seen.insert(pack.id.as_str()) {
            return Err(unrepresentable(&pack.id, "duplicate pack id"));
        }
        render_pack(pack, &mut files, &mut layer.rules)?;
    }
    for pack in packs {
        layer.packs.push(PackPin {
            id: pack.id.clone(),
            version: pack.version.clone(),
            sha256: pack_tree_digest(&files, &pack.id),
        });
    }
    layer.packs.sort_by(|a, b| a.id.cmp(&b.id));
    layer
        .rules
        .sort_by(|a, b| (&a.pack_id, &a.id).cmp(&(&b.pack_id, &b.id)));
    files.insert(
        PATH_LAYER_SETTINGS.into(),
        render(PATH_LAYER_SETTINGS, &layer)?.into_bytes(),
    );
    let config = RepoConfig {
        schema_version: REPO_SCHEMA_VERSION.into(),
        organisation_id: organisation_id.into(),
        revision,
    };
    files.insert(
        PATH_REPO_CONFIG.into(),
        render(PATH_REPO_CONFIG, &config)?.into_bytes(),
    );
    Ok(files)
}

fn render_pack(
    pack: &PolicyPack,
    files: &mut PolicyTree,
    settings: &mut Vec<RuleSetting>,
) -> Result<(), OrgBundleError> {
    check_id("pack id", &pack.id)?;
    let mut rule_ids = BTreeSet::new();
    let mut entries = Vec::with_capacity(pack.rules.len());
    for rule in &pack.rules {
        check_id("rule id", &rule.id)?;
        if !rule_ids.insert(rule.id.as_str()) {
            return Err(unrepresentable(
                &format!("{}/{}", pack.id, rule.id),
                "duplicate rule id",
            ));
        }
        let cedar_path = rule.cedar.as_ref().map(|source| {
            let relative = rule_file(&rule.id);
            files.insert(
                format!("{}/{relative}", pack_dir(&pack.id)),
                source.clone().into_bytes(),
            );
            relative
        });
        entries.push(RuleEntry {
            id: rule.id.clone(),
            title: rule.title.clone(),
            description: rule.description.clone(),
            reason_template: rule.reason_template.clone(),
            cedar: cedar_path,
            action_classes: rule.matcher.action_classes.clone(),
            target_prefixes: rule.matcher.target_prefixes.clone(),
            target_contains: rule.matcher.target_contains.clone(),
            agents: rule.matcher.agents.clone(),
        });
        settings.push(RuleSetting {
            pack_id: pack.id.clone(),
            id: rule.id.clone(),
            mode: rule.mode,
            min_grade: rule.min_grade,
            enabled: rule.enabled,
            locked: rule.locked,
        });
    }
    let doc = PackFile {
        id: pack.id.clone(),
        name: pack.name.clone(),
        description: pack.description.clone(),
        version: pack.version.clone(),
        channel: pack.channel.clone(),
        declared_reads: pack.declared_reads.clone(),
        rules: entries,
    };
    let path = pack_file_path(&pack.id);
    files.insert(path.clone(), render(&path, &doc)?.into_bytes());
    Ok(())
}

pub(super) fn parse_content(
    files: &PolicyTree,
) -> Result<(RepoConfig, Vec<PolicyPack>), OrgBundleError> {
    let config: RepoConfig = parse(PATH_REPO_CONFIG, &text(files, PATH_REPO_CONFIG)?)?;
    if config.schema_version != REPO_SCHEMA_VERSION {
        return Err(malformed(
            PATH_REPO_CONFIG,
            format!("unsupported schema_version `{}`", config.schema_version),
        ));
    }
    let layer: LayerSettings = parse(PATH_LAYER_SETTINGS, &text(files, PATH_LAYER_SETTINGS)?)?;
    let mut settings: BTreeMap<(String, String), &RuleSetting> = BTreeMap::new();
    for rule in &layer.rules {
        if settings
            .insert((rule.pack_id.clone(), rule.id.clone()), rule)
            .is_some()
        {
            return Err(malformed(
                PATH_LAYER_SETTINGS,
                format!("duplicate setting for rule `{}/{}`", rule.pack_id, rule.id),
            ));
        }
    }
    let mut packs = Vec::with_capacity(layer.packs.len());
    let mut claimed: BTreeSet<(String, String)> = BTreeSet::new();
    for pin in &layer.packs {
        check_id("pack id", &pin.id)?;
        let path = pack_file_path(&pin.id);
        let doc: PackFile = parse(&path, &text(files, &path)?)?;
        if doc.id != pin.id || doc.version != pin.version {
            return Err(malformed(&path, "does not match its layer pin".into()));
        }
        if pack_tree_digest(files, &pin.id) != pin.sha256 {
            return Err(OrgBundleError::Integrity {
                path: path.clone(),
                detail: "the pack files do not match the digest the layer pins".into(),
            });
        }
        packs.push(build_pack(files, doc, &settings, &mut claimed)?);
    }
    if let Some(stray) = settings.keys().find(|key| !claimed.contains(*key)) {
        return Err(malformed(
            PATH_LAYER_SETTINGS,
            format!("setting for unknown rule `{}/{}`", stray.0, stray.1),
        ));
    }
    reject_unreferenced(files, &packs)?;
    Ok((config, packs))
}

fn build_pack(
    files: &PolicyTree,
    doc: PackFile,
    settings: &BTreeMap<(String, String), &RuleSetting>,
    claimed: &mut BTreeSet<(String, String)>,
) -> Result<PolicyPack, OrgBundleError> {
    let mut rules = Vec::with_capacity(doc.rules.len());
    for entry in doc.rules {
        check_id("rule id", &entry.id)?;
        let key = (doc.id.clone(), entry.id.clone());
        let setting = settings.get(&key).ok_or_else(|| {
            malformed(
                PATH_LAYER_SETTINGS,
                format!("no setting for rule `{}/{}`", doc.id, entry.id),
            )
        })?;
        if !claimed.insert(key) {
            return Err(malformed(
                &pack_file_path(&doc.id),
                format!("rule `{}` is listed twice", entry.id),
            ));
        }
        let cedar = match &entry.cedar {
            Some(relative) if *relative == rule_file(&entry.id) => {
                Some(text(files, &format!("{}/{relative}", pack_dir(&doc.id)))?)
            }
            Some(other) => {
                return Err(malformed(
                    &pack_file_path(&doc.id),
                    format!("rule `{}` names the unexpected file `{other}`", entry.id),
                ));
            }
            None => None,
        };
        rules.push(PolicyRule {
            id: entry.id,
            title: entry.title,
            description: entry.description,
            mode: setting.mode,
            min_grade: setting.min_grade,
            enabled: setting.enabled,
            locked: setting.locked,
            matcher: RuleMatch {
                action_classes: entry.action_classes,
                target_prefixes: entry.target_prefixes,
                target_contains: entry.target_contains,
                agents: entry.agents,
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: entry.reason_template,
            cedar,
        });
    }
    Ok(PolicyPack {
        id: doc.id,
        name: doc.name,
        description: doc.description,
        version: doc.version,
        channel: doc.channel,
        rules,
        key_id: None,
        signature: None,
        declared_reads: doc.declared_reads,
    })
}

fn reject_unreferenced(files: &PolicyTree, packs: &[PolicyPack]) -> Result<(), OrgBundleError> {
    let mut expected: BTreeSet<String> =
        BTreeSet::from([PATH_REPO_CONFIG.to_owned(), PATH_LAYER_SETTINGS.to_owned()]);
    for pack in packs {
        expected.insert(pack_file_path(&pack.id));
        for rule in pack.rules.iter().filter(|r| r.cedar.is_some()) {
            expected.insert(format!("{}/{}", pack_dir(&pack.id), rule_file(&rule.id)));
        }
    }
    match files
        .keys()
        .find(|path| is_content_path(path) && !expected.contains(*path))
    {
        Some(path) => Err(malformed(path, "is not referenced by the layer".into())),
        None => Ok(()),
    }
}

fn pack_tree_digest(files: &PolicyTree, pack_id: &str) -> String {
    let prefix = format!("{}/", pack_dir(pack_id));
    let listing: String = files
        .iter()
        .filter(|(path, _)| path.starts_with(&prefix))
        .map(|(path, bytes)| format!("{path}\t{}\n", sha256_hex(bytes)))
        .collect();
    domain_sha256_hex(PACK_DIGEST_DOMAIN, listing.as_bytes())
}

fn pack_file_path(pack_id: &str) -> String {
    format!("{}/{PACK_FILE}", pack_dir(pack_id))
}

fn rule_file(rule_id: &str) -> String {
    format!("{RULES_DIR}/{}{RULE_EXTENSION}", encode_segment(rule_id))
}

fn text(files: &PolicyTree, path: &str) -> Result<String, OrgBundleError> {
    let bytes = files
        .get(path)
        .ok_or_else(|| malformed(path, "is missing".into()))?;
    String::from_utf8(bytes.clone()).map_err(|_| malformed(path, "is not UTF-8 text".into()))
}

fn pack_dir(pack_id: &str) -> String {
    format!("{PACKS_DIR}/{}", encode_segment(pack_id))
}

/// Percent-encodes an id into one path segment. The encoding is reversible, so two ids never
/// share a file, and a segment never starts with `.` or contains a separator.
fn encode_segment(id: &str) -> String {
    let mut out = String::with_capacity(id.len());
    for (index, byte) in id.bytes().enumerate() {
        let plain = byte.is_ascii_alphanumeric()
            || matches!(byte, b'_' | b'-')
            || (byte == b'.' && index > 0);
        if plain {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn check_id(what: &str, id: &str) -> Result<(), OrgBundleError> {
    if id.trim().is_empty() {
        return Err(unrepresentable(id, &format!("a {what} cannot be empty")));
    }
    Ok(())
}

fn malformed(path: &str, detail: String) -> OrgBundleError {
    OrgBundleError::Malformed {
        path: path.to_owned(),
        detail,
    }
}

fn unrepresentable(path: &str, detail: &str) -> OrgBundleError {
    OrgBundleError::Unrepresentable {
        path: path.to_owned(),
        detail: detail.to_owned(),
    }
}
