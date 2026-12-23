// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

pub mod action_bundle;
pub mod action_effect_validate;
pub mod action_loader;
pub mod action_methods;
pub mod action_model;
pub mod action_tree;
pub mod action_validate;
mod catalogue_icons;
pub mod emit_actions;
pub mod emit_actions_rust;
pub mod emit_brand;
pub mod emit_catalogue;
mod emit_catalogue_rust;
pub mod emit_contracts;
pub mod emit_i18n;
pub mod emit_live_limits_ts;
pub mod emit_routes_rust;
pub mod emit_routes_ts;
pub mod emit_rust;
pub mod emit_rust_extra;
pub mod emit_topics_rust;
pub mod emit_web;
pub mod entity_validate;
pub mod loader;
pub mod loader_extra;
pub mod model;
pub mod route_literals;
pub mod route_loader;
pub mod route_model;
pub mod route_tree;
pub mod route_validate;
pub mod toml_doc;
pub mod validate;
pub mod validate_extra;
pub mod validate_health;

use std::fs;
use std::path::{Path, PathBuf};

use crate::emit_actions::{
    ACTIONS_JSON_PATH, REGISTRY_TS_PATH, render_actions_json, render_registry_ts,
};
use crate::emit_actions_rust::{ACTIONS_RS_PATH, render_actions_rs};
use crate::emit_brand::{
    BRAND_ASSETS_JSON_PATH, BRAND_LITERALS_JSON_PATH, WEB_BRAND_ASSETS_PATH,
    render_brand_assets_json, render_brand_literals_json, render_web_brand_assets_ts,
};
use crate::emit_catalogue::{CATALOGUE_GENERATED_PATHS, render_catalogue_artifacts};
use crate::emit_contracts::{
    render_ansi_palette_json, render_cli_json, render_email_tokens_css, render_notifications_json,
    render_routes_json, render_rune_theme_json, render_shortcuts_json,
};
use crate::emit_i18n::render_i18n_generated_ts;
use crate::emit_live_limits_ts::{LIVE_LIMITS_TS_PATH, render_live_limits_ts};
use crate::emit_routes_rust::{ROUTE_ID_RS_PATH, render_route_id_rs};
use crate::emit_routes_ts::{ROUTES_TS_PATH, render_routes_ts};
use crate::emit_rust::{render_grdr_messages, render_grdr_strings};
use crate::emit_topics_rust::{LIVE_TOPIC_RS_PATH, render_live_topic_rs};
use crate::emit_web::{render_tokens_css, render_tokens_ts};
use crate::loader::load_interface_bundle;
use crate::model::{GenError, InterfaceBundle};
use crate::route_literals::{literals_error, scan_repo};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunMode {
    Write,
    Check,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneratedArtifact {
    pub relative_path: &'static str,
    pub content: String,
}

/// Renders all deterministic Rust, Web, and cross-surface contract artifacts from `InterfaceBundle`.
pub fn render_artifacts(bundle: &InterfaceBundle) -> Result<Vec<GeneratedArtifact>, GenError> {
    let limits =
        grdr_schema::limits::load_embedded_limits().map_err(|err| GenError::Validation {
            file: "contracts/limits.toml".into(),
            detail: err.to_string(),
        })?;
    let mut artifacts = vec![
        GeneratedArtifact {
            relative_path: "crates/grdr-strings/src/generated.rs",
            content: render_grdr_strings(bundle),
        },
        GeneratedArtifact {
            relative_path: "crates/grdr-messages/src/generated.rs",
            content: render_grdr_messages(bundle),
        },
        GeneratedArtifact {
            relative_path: "web/packages/tokens/src/tokens.css",
            content: render_tokens_css(bundle),
        },
        GeneratedArtifact {
            relative_path: "web/packages/tokens/src/index.ts",
            content: render_tokens_ts(bundle),
        },
        GeneratedArtifact {
            relative_path: WEB_BRAND_ASSETS_PATH,
            content: render_web_brand_assets_ts(bundle),
        },
        GeneratedArtifact {
            relative_path: "web/packages/i18n/src/generated.ts",
            content: render_i18n_generated_ts(bundle),
        },
        GeneratedArtifact {
            relative_path: ROUTES_TS_PATH,
            content: render_routes_ts(bundle),
        },
        GeneratedArtifact {
            relative_path: ROUTE_ID_RS_PATH,
            content: render_route_id_rs(bundle),
        },
        GeneratedArtifact {
            relative_path: LIVE_LIMITS_TS_PATH,
            content: render_live_limits_ts(bundle, &limits.server.live_stream),
        },
        GeneratedArtifact {
            relative_path: LIVE_TOPIC_RS_PATH,
            content: render_live_topic_rs(bundle),
        },
        GeneratedArtifact {
            relative_path: REGISTRY_TS_PATH,
            content: render_registry_ts(bundle)?,
        },
        GeneratedArtifact {
            relative_path: ACTIONS_RS_PATH,
            content: render_actions_rs(bundle),
        },
        GeneratedArtifact {
            relative_path: ACTIONS_JSON_PATH,
            content: render_actions_json(bundle)?,
        },
        GeneratedArtifact {
            relative_path: "contracts/interface/generated/rune-theme.json",
            content: render_rune_theme_json(bundle)?,
        },
        GeneratedArtifact {
            relative_path: "contracts/interface/generated/routes.json",
            content: render_routes_json(bundle)?,
        },
        GeneratedArtifact {
            relative_path: "contracts/interface/generated/cli-contract.json",
            content: render_cli_json(bundle)?,
        },
        GeneratedArtifact {
            relative_path: "contracts/interface/generated/shortcuts.json",
            content: render_shortcuts_json(bundle)?,
        },
        GeneratedArtifact {
            relative_path: "contracts/interface/generated/notifications.json",
            content: render_notifications_json(bundle)?,
        },
        GeneratedArtifact {
            relative_path: "contracts/interface/generated/ansi-palette.json",
            content: render_ansi_palette_json(bundle)?,
        },
        GeneratedArtifact {
            relative_path: "contracts/interface/generated/email-tokens.css",
            content: render_email_tokens_css(bundle),
        },
        GeneratedArtifact {
            relative_path: BRAND_ASSETS_JSON_PATH,
            content: render_brand_assets_json(bundle)?,
        },
    ];
    let mut generated: Vec<&str> = artifacts.iter().map(|a| a.relative_path).collect();
    generated.extend_from_slice(CATALOGUE_GENERATED_PATHS);
    generated.push(BRAND_LITERALS_JSON_PATH);
    let literals = render_brand_literals_json(bundle, &generated)?;
    artifacts.push(GeneratedArtifact {
        relative_path: BRAND_LITERALS_JSON_PATH,
        content: literals,
    });
    Ok(artifacts)
}

/// Runs generation (`RunMode::Write`) or drift verification (`RunMode::Check`) at `repo_root`.
pub fn run(repo_root: &Path, mode: RunMode) -> Result<Vec<PathBuf>, GenError> {
    let bundle = load_interface_bundle(repo_root)?;
    let mut artifacts = render_artifacts(&bundle)?;
    artifacts.extend(render_catalogue_artifacts(repo_root, &bundle)?);
    let paths = write_or_check(repo_root, mode, artifacts)?;
    let literals = scan_repo(repo_root, &bundle.routes)?;
    if literals.is_empty() {
        Ok(paths)
    } else {
        Err(literals_error(&literals))
    }
}

fn write_or_check(
    repo_root: &Path,
    mode: RunMode,
    artifacts: Vec<GeneratedArtifact>,
) -> Result<Vec<PathBuf>, GenError> {
    match mode {
        RunMode::Write => {
            let mut written = Vec::with_capacity(artifacts.len());
            for artifact in artifacts {
                let target = repo_root.join(artifact.relative_path);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|source| GenError::Io {
                        path: parent.to_path_buf(),
                        source,
                    })?;
                }
                fs::write(&target, artifact.content.as_bytes()).map_err(|source| GenError::Io {
                    path: target.clone(),
                    source,
                })?;
                written.push(target);
            }
            Ok(written)
        }
        RunMode::Check => {
            let mut drifted = Vec::new();
            let mut checked = Vec::with_capacity(artifacts.len());
            for artifact in artifacts {
                let target = repo_root.join(artifact.relative_path);
                let existing = match fs::read_to_string(&target) {
                    Ok(content) => normalize_lf(&content),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
                    Err(source) => {
                        return Err(GenError::Io {
                            path: target,
                            source,
                        });
                    }
                };
                if existing != normalize_lf(&artifact.content) {
                    drifted.push(artifact.relative_path);
                }
                checked.push(target);
            }
            if !drifted.is_empty() {
                return Err(GenError::Drift {
                    count: drifted.len(),
                    files: drifted.join(", "),
                });
            }
            Ok(checked)
        }
    }
}

fn normalize_lf(raw: &str) -> String {
    raw.replace("\r\n", "\n")
}
