// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Every file derived from the catalogue agent entries (`packs/catalogue/agents/*.yaml`, `P14`):
//! the protected-path and L0 image lists, the L0 SIEM exports, the fast-floor tables of
//! `grdr-model`, `grdr-fastpath` and the WASM Essentials pack, the launcher and macOS sensor
//! tables, and the agent support list. Adding an agent is one entry file and one run of
//! `cargo run -p grdr-interface-gen`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use grdr_agents::derived_lists::{
    AGENT_CONTROL_LIST_PATH, AgentControlPaths, L0_AGENT_IMAGES_PATH, agent_control_paths,
    l0_agent_images, render_agent_control_list, render_l0_agent_images,
};
use grdr_agents::{AgentCatalogue, AgentSupportTier};
use grdr_core::detect::l0::{L0Target, compile_l0_target_with_vars};
use grdr_core::detect::sigma::parse_sigma_rule;
use grdr_model::eval::{essentials_pack_with_rules, essentials_rules_with};
use grdr_peer_os::OsLocalFs;
use serde_json::json;

use crate::GeneratedArtifact;
use crate::emit_catalogue_rust::{
    render_env_markers_rs, render_fastpath_catalogue_rs, render_macos_harnesses_rs,
    render_model_catalogue_rs,
};
use crate::model::{GenError, InterfaceBundle};

const CATALOGUE_REL: &str = "packs/catalogue";
const L0_SOURCE_RULE: &str = "packs/detections/rules/det-37-encoded-or-nested-payload.yaml";
const L0_IMAGES_VAR: &str = "grdr_agent_images";
const L0_EXPORTS: [(L0Target, &str); 6] = [
    (L0Target::Kql, "packs/l0/compiled-kql.kql"),
    (L0Target::LogScale, "packs/l0/compiled-logscale.logscale"),
    (L0Target::Eql, "packs/l0/compiled-eql.eql"),
    (L0Target::Xql, "packs/l0/compiled-xql.xql"),
    (L0Target::Spl, "packs/l0/compiled-spl.spl"),
    (L0Target::GenericSigma, "packs/l0/portable-rules.yaml"),
];
const WASM_ESSENTIALS_PATH: &str = "crates/grdr-wasm/manifests/essentials-pack.json";
const AGENT_SUPPORT_PATH: &str = "contracts/interface/generated/agent-support.json";
pub(crate) const CATALOGUE_GENERATED_PATHS: &[&str] = &[
    AGENT_CONTROL_LIST_PATH,
    L0_AGENT_IMAGES_PATH,
    "crates/grdr-model/src/catalogue_generated.rs",
    "crates/grdr-fastpath/src/catalogue_generated.rs",
    "crates/grdr-sandbox-engine/src/catalogue_env_markers.rs",
    "crates/grdr-sensor-macos/src/catalogue_generated.rs",
    WASM_ESSENTIALS_PATH,
    AGENT_SUPPORT_PATH,
    "packs/l0/compiled-kql.kql",
    "packs/l0/compiled-logscale.logscale",
    "packs/l0/compiled-eql.eql",
    "packs/l0/compiled-xql.xql",
    "packs/l0/compiled-spl.spl",
    "packs/l0/portable-rules.yaml",
];

/// Renders every catalogue-derived artifact from the entries under `repo_root`.
pub fn render_catalogue_artifacts(
    repo_root: &Path,
    bundle: &InterfaceBundle,
) -> Result<Vec<GeneratedArtifact>, GenError> {
    let catalogue = AgentCatalogue::load_from_dir(&repo_root.join(CATALOGUE_REL), &OsLocalFs)
        .map_err(|e| catalogue_err(CATALOGUE_REL, &e))?;
    let control = agent_control_paths(&catalogue).map_err(|e| catalogue_err(CATALOGUE_REL, &e))?;
    let needles = floor_needles(&control);
    let needle_refs: Vec<&str> = needles.iter().map(String::as_str).collect();

    let mut out = vec![
        GeneratedArtifact {
            relative_path: AGENT_CONTROL_LIST_PATH,
            content: render_agent_control_list(&catalogue)
                .map_err(|e| catalogue_err(CATALOGUE_REL, &e))?,
        },
        GeneratedArtifact {
            relative_path: L0_AGENT_IMAGES_PATH,
            content: render_l0_agent_images(&catalogue),
        },
        GeneratedArtifact {
            relative_path: "crates/grdr-model/src/catalogue_generated.rs",
            content: render_model_catalogue_rs(bundle, &needle_refs),
        },
        GeneratedArtifact {
            relative_path: "crates/grdr-fastpath/src/catalogue_generated.rs",
            content: render_fastpath_catalogue_rs(bundle, &catalogue, &needle_refs),
        },
        GeneratedArtifact {
            relative_path: "crates/grdr-sandbox-engine/src/catalogue_env_markers.rs",
            content: render_env_markers_rs(bundle, &catalogue),
        },
        GeneratedArtifact {
            relative_path: "crates/grdr-sensor-macos/src/catalogue_generated.rs",
            content: render_macos_harnesses_rs(bundle, &catalogue),
        },
        GeneratedArtifact {
            relative_path: WASM_ESSENTIALS_PATH,
            content: render_wasm_essentials(&needle_refs)?,
        },
        GeneratedArtifact {
            relative_path: AGENT_SUPPORT_PATH,
            content: render_agent_support(&catalogue)?,
        },
    ];
    out.extend(render_l0_exports(
        repo_root,
        &catalogue,
        &bundle.brand.product_name,
    )?);
    Ok(out)
}

/// Path needles matched by the fast floors for agent control files: every subpath or folder
/// (`dir/`), and each bare name (`AGENTS.md`, `.claude.json`) unprefixed so fast floors can match
/// whole segments and directory stems directly. A needle subsumed under segment semantics by a
/// shorter needle is omitted so the signed floor table stays under its rule limit.
#[must_use]
pub fn floor_needles(control: &AgentControlPaths) -> Vec<String> {
    let mut all: Vec<String> = control.paths.clone();
    all.extend(control.names.iter().cloned());
    all.sort_by(|a, b| {
        a.trim_end_matches('/')
            .len()
            .cmp(&b.trim_end_matches('/').len())
            .then_with(|| a.len().cmp(&b.len()))
            .then_with(|| a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()))
            .then_with(|| a.cmp(b))
    });
    all.dedup();
    let mut kept: Vec<String> = Vec::new();
    let mut kept_lower: Vec<String> = Vec::new();
    for needle in all {
        let low = needle.to_ascii_lowercase();
        if kept_lower
            .iter()
            .any(|other| grdr_fastpath::contains_segment_icase(&low, other.as_str()))
        {
            continue;
        }
        kept.push(needle);
        kept_lower.push(low);
    }
    kept.sort();
    kept
}

fn render_wasm_essentials(needles: &[&str]) -> Result<String, GenError> {
    let pack = essentials_pack_with_rules(essentials_rules_with(needles));
    let mut text = serde_json::to_string_pretty(&pack).map_err(|source| GenError::Json {
        path: WASM_ESSENTIALS_PATH.into(),
        source,
    })?;
    text.push('\n');
    Ok(text)
}

fn render_agent_support(catalogue: &AgentCatalogue) -> Result<String, GenError> {
    let agents: Vec<_> = catalogue
        .agents()
        .iter()
        .map(|agent| {
            let tier = match agent.support_tier {
                AgentSupportTier::Tier1 => "tier1",
                AgentSupportTier::Tier2 => "tier2",
            };
            json!({ "id": agent.id, "name": agent.name, "support_tier": tier })
        })
        .collect();
    let doc = json!({ "schema": "grdr.agent-support.v1", "agents": agents });
    let mut text = serde_json::to_string_pretty(&doc).map_err(|source| GenError::Json {
        path: AGENT_SUPPORT_PATH.into(),
        source,
    })?;
    text.push('\n');
    Ok(text)
}

fn l0_export_header(target: L0Target, product_name: &str) -> String {
    match target {
        L0Target::Kql => {
            format!(
                "// {product_name} L0 KQL Export (Defender DeviceId containment join enabled)\n"
            )
        }
        _ => String::new(),
    }
}

fn render_l0_exports(
    repo_root: &Path,
    catalogue: &AgentCatalogue,
    product_name: &str,
) -> Result<Vec<GeneratedArtifact>, GenError> {
    let source_path = repo_root.join(L0_SOURCE_RULE);
    let raw = fs::read_to_string(&source_path).map_err(|source| GenError::Io {
        path: source_path,
        source,
    })?;
    let rule = parse_sigma_rule(&raw).map_err(|e| l0_err(&e.to_string()))?;
    let vars = BTreeMap::from([(L0_IMAGES_VAR.to_owned(), l0_agent_images(catalogue))]);
    L0_EXPORTS
        .iter()
        .map(|(target, rel)| {
            let compiled = compile_l0_target_with_vars(&rule, *target, vars.clone())
                .map_err(|e| l0_err(&e.to_string()))?;
            let header = l0_export_header(*target, product_name);
            Ok(GeneratedArtifact {
                relative_path: rel,
                content: format!("{header}{}\n", compiled.query.trim()),
            })
        })
        .collect()
}

fn catalogue_err(file: &str, err: &grdr_model::CodedError) -> GenError {
    GenError::Validation {
        file: file.to_owned(),
        detail: format!("{}: {}", err.code, err.message),
    }
}

fn l0_err(detail: &str) -> GenError {
    GenError::Validation {
        file: L0_SOURCE_RULE.to_owned(),
        detail: detail.to_owned(),
    }
}
