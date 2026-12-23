// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::action_bundle::load_action_registry;
use crate::catalogue_icons::{AGENT_KIND, load_catalogue_harness_icons};
use crate::loader_extra::{
    ensure_not_symlink, load_optional_cli, load_optional_notifications, load_optional_shortcuts,
    load_translations, opt_str, opt_str_array, opt_table_array, parse_toml_file, req_str,
    req_table, req_table_array, sorted_mf2_files,
};
use crate::model::{
    BaseTokensFile, BrandSpec, ExtendedTokensFile, ForbiddenTerm, GenError, HarnessIconSpec,
    IconCatalogSpec, IconSpec, InterfaceBundle, InterfaceLimits, LocaleSpec, MessageSpec,
    OsIconSpec, PresentationSpec, TokenBundle, VocabularySpec, VocabularyTerm,
};
use crate::route_loader::parse_route_registry;
use crate::route_model::RouteTree;
use crate::route_tree::build_route_tree;
use crate::route_validate::RouteRefs;
use crate::toml_doc::TomlValue;
use crate::validate::validate_bundle;

/// Loads and validates all single-source specs under `contracts/interface/`.
pub fn load_interface_bundle(repo_root: &Path) -> Result<InterfaceBundle, GenError> {
    let iface = repo_root.join("contracts").join("interface");
    let brand = load_brand(repo_root)?;
    let limits = load_limits(&repo_root.join("contracts").join("limits.toml"))?;
    let tokens = load_tokens(&iface)?;
    let locales = load_locales(&iface.join("strings").join("locales.toml"))?;
    let messages = load_messages(&iface.join("strings").join("src"))?;
    let translations = load_translations(&iface.join("strings").join("tr"))?;
    let vocabulary = load_vocabulary(&iface.join("vocabulary.toml"))?;
    let icon_catalog = load_icons(&iface.join("icons.toml"))?;
    let mut harness_icons = load_catalogue_harness_icons(repo_root)?;
    harness_icons.extend(icon_catalog.harnesses);
    let presentations = load_presentations(&iface.join("presentation.toml"))?;
    let routes = load_route_tree(&iface, &icon_catalog.icons, &messages)?;
    let cli = load_optional_cli(&iface.join("cli.toml"))?;
    let shortcuts = load_optional_shortcuts(&iface.join("shortcuts.toml"))?;
    let actions = load_action_registry(
        &iface,
        &icon_catalog.icons,
        &messages,
        &presentations,
        &routes,
        &shortcuts,
    )?;
    let notifications = load_optional_notifications(&iface.join("notifications.toml"))?;

    let bundle = InterfaceBundle {
        brand,
        limits,
        tokens,
        locales,
        messages,
        translations,
        vocabulary,
        icons: icon_catalog.icons,
        harness_icons,
        os_icons: icon_catalog.operating_systems,
        presentations,
        routes,
        cli,
        shortcuts,
        actions,
        notifications,
    };
    validate_bundle(&bundle)?;
    Ok(bundle)
}

fn load_route_tree(
    iface: &Path,
    icons: &[IconSpec],
    messages: &[MessageSpec],
) -> Result<RouteTree, GenError> {
    let registry = parse_route_registry(
        &read_text(&iface.join("routes.toml"))?,
        &read_text(&iface.join("permissions.toml"))?,
    )?;
    let icon_keys = icons.iter().map(|i| i.key.as_str()).collect();
    let message_keys = messages.iter().map(|m| m.id.as_str()).collect();
    build_route_tree(
        registry,
        &RouteRefs {
            icons: &icon_keys,
            messages: &message_keys,
        },
    )
}

fn read_text(path: &Path) -> Result<String, GenError> {
    ensure_not_symlink(path, "contracts/interface")?;
    fs::read_to_string(path).map_err(|source| GenError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn load_brand(repo_root: &Path) -> Result<BrandSpec, GenError> {
    let file = grdr_schema::brand::MANIFEST_PATH;
    let raw = read_text(&repo_root.join(file))?;
    let brand =
        grdr_schema::BrandManifest::parse_source(&raw).map_err(|err| GenError::Validation {
            file: file.to_owned(),
            detail: err.to_string(),
        })?;
    let literals = brand.literals().map_err(|err| GenError::Validation {
        file: file.to_owned(),
        detail: err.to_string(),
    })?;
    let assets = &brand.assets;
    for (key, asset) in [
        ("assets.logo_light", &assets.logo_light),
        ("assets.logo_dark", &assets.logo_dark),
    ] {
        let relative = Path::new(asset);
        let inside_repo = relative.is_relative()
            && relative
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)));
        if !inside_repo || !repo_root.join(relative).is_file() {
            return Err(GenError::Validation {
                file: file.to_owned(),
                detail: format!("{key} `{asset}` is not a file inside the repository"),
            });
        }
    }
    let source_url = load_source_url(repo_root)?;
    let tokens = brand.tokens;
    Ok(BrandSpec {
        product_name: brand.identity.product_name,
        short_name: brand.identity.short_name,
        accent: tokens.accent,
        accent_dark: tokens.accent_dark,
        surface_light: tokens.surface_light,
        surface_dark: tokens.surface_dark,
        font_sans: tokens.font_sans,
        font_mono: tokens.font_mono,
        copyright_holder: brand.legal.copyright_holder,
        assets: brand.assets,
        literals,
        docs_host: brand.hosts.docs.value,
        docs_url: brand.links.docs,
        source_url,
    })
}

fn load_source_url(repo_root: &Path) -> Result<String, GenError> {
    let file = "deploy/release/dist.toml";
    let doc = parse_toml_file(&repo_root.join(file))?;
    let sources = req_table_array(&doc, "updates.sources", file)?;
    let mut best: Option<(u32, String)> = None;
    for source in sources {
        if opt_str(source, "role").as_deref() != Some("targets") {
            continue;
        }
        let priority = match source.get("priority") {
            None => 100_u32,
            Some(value) => value
                .as_i64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| GenError::Validation {
                    file: file.to_owned(),
                    detail: "updates.sources.priority must be a non-negative 32-bit integer"
                        .to_owned(),
                })?,
        };
        let uri = req_str(source, "uri", file)?;
        if best.as_ref().is_none_or(|(cur, _)| priority < *cur) {
            best = Some((priority, uri));
        }
    }
    let Some((_, targets_origin)) = best else {
        return Err(GenError::Validation {
            file: file.to_owned(),
            detail: "missing [[updates.sources]] entry with role = 'targets'".to_owned(),
        });
    };
    targets_origin
        .trim_end_matches('/')
        .strip_suffix("/releases/download")
        .filter(|base| !base.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| GenError::Validation {
            file: file.to_owned(),
            detail: "targets update source uri must end with '/releases/download'".to_owned(),
        })
}

fn load_limits(path: &Path) -> Result<InterfaceLimits, GenError> {
    let file = "contracts/limits.toml".to_owned();
    let doc = parse_toml_file(path)?;
    let ui = req_table(&doc, "endpoint.ui", &file)?;
    let raw = ui
        .get("console_quoted_max_chars")
        .and_then(TomlValue::as_i64)
        .ok_or_else(|| GenError::Validation {
            file: file.clone(),
            detail: "missing integer field 'endpoint.ui.console_quoted_max_chars'".to_owned(),
        })?;
    let quoted_max_chars =
        u32::try_from(raw)
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| GenError::Validation {
                file,
                detail: "'endpoint.ui.console_quoted_max_chars' must be a positive 32-bit integer"
                    .to_owned(),
            })?;
    Ok(InterfaceLimits { quoted_max_chars })
}

fn load_tokens(iface: &Path) -> Result<TokenBundle, GenError> {
    let base_path = iface.join("tokens.json");
    let base_text = read_text(&base_path)?;
    let base: BaseTokensFile =
        serde_json::from_str(&base_text).map_err(|source| GenError::Json {
            path: base_path,
            source,
        })?;

    let ext_path = iface.join("tokens").join("studio-extended.json");
    let ext_text = read_text(&ext_path)?;
    let extended: ExtendedTokensFile =
        serde_json::from_str(&ext_text).map_err(|source| GenError::Json {
            path: ext_path,
            source,
        })?;

    let light_resolved = resolve_theme_map(&base.light, &extended.light, &base)?;
    let dark_resolved = resolve_theme_map(&base.dark, &extended.dark, &base)?;

    Ok(TokenBundle {
        base,
        extended,
        light_resolved,
        dark_resolved,
    })
}

fn resolve_theme_map(
    base_theme: &BTreeMap<String, String>,
    ext_theme: &BTreeMap<String, String>,
    base_all: &BaseTokensFile,
) -> Result<BTreeMap<String, String>, GenError> {
    let mut merged = BTreeMap::new();
    for (k, v) in base_theme {
        merged.insert(k.clone(), v.clone());
    }
    for (k, v) in ext_theme {
        merged.insert(k.clone(), resolve_refs(v, base_all)?);
    }
    Ok(merged)
}

fn resolve_refs(raw: &str, base: &BaseTokensFile) -> Result<String, GenError> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((before, after_open)) = rest.split_once('{') {
        out.push_str(before);
        let Some((token_ref, after_close)) = after_open.split_once('}') else {
            return Err(GenError::UnresolvedTokenRef {
                reference: raw.to_owned(),
            });
        };
        let resolved =
            lookup_token_ref(token_ref, base).ok_or_else(|| GenError::UnresolvedTokenRef {
                reference: token_ref.to_owned(),
            })?;
        out.push_str(resolved);
        rest = after_close;
    }
    out.push_str(rest);
    Ok(out)
}

fn lookup_token_ref<'a>(token_ref: &str, base: &'a BaseTokensFile) -> Option<&'a str> {
    let (group, key) = token_ref.split_once('.')?;
    match group {
        "light" => base.light.get(key).map(String::as_str),
        "dark" => base.dark.get(key).map(String::as_str),
        _ => None,
    }
}

fn load_locales(path: &Path) -> Result<Vec<LocaleSpec>, GenError> {
    let doc = parse_toml_file(path)?;
    let file = "contracts/interface/strings/locales.toml".to_owned();
    let rows = req_table_array(&doc, "locale", &file)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let tag = req_str(row, "tag", &file)?;
        out.push(LocaleSpec {
            native_name: opt_str(row, "native_name").unwrap_or_else(|| tag.clone()),
            rust_variant: req_str(row, "rust_variant", &file)?,
            tier: req_str(row, "tier", &file)?,
            script: req_str(row, "script", &file)?,
            direction: req_str(row, "direction", &file)?,
            fallback: opt_str(row, "fallback").unwrap_or_else(|| "en-US".to_owned()),
            aliases: opt_str_array(row, "aliases"),
            tag,
        });
    }
    Ok(out)
}

fn load_messages(dir: &Path) -> Result<Vec<MessageSpec>, GenError> {
    let paths = sorted_mf2_files(dir)?;
    let mut out = Vec::new();
    for path in paths {
        let ns = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".mf2.toml"))
            .unwrap_or("common")
            .to_owned();
        let file = format!("contracts/interface/strings/src/{ns}.mf2.toml");
        let doc = parse_toml_file(&path)?;
        for (id, val) in doc {
            let table = val.as_table().ok_or_else(|| GenError::Validation {
                file: file.clone(),
                detail: format!("entry '{id}' must be a table"),
            })?;
            out.push(MessageSpec {
                id,
                namespace: ns.clone(),
                rust_variant: opt_str(table, "rust_variant"),
                desc: req_str(table, "desc", &file)?,
                max: table.get("max").and_then(TomlValue::as_i64),
                risk: opt_str(table, "risk").unwrap_or_else(|| "normal".to_owned()),
                msg: req_str(table, "msg", &file)?,
            });
        }
    }
    Ok(out)
}

fn load_vocabulary(path: &Path) -> Result<VocabularySpec, GenError> {
    let doc = parse_toml_file(path)?;
    let file = "contracts/interface/vocabulary.toml".to_owned();
    let brand_tbl = req_table(&doc, "brand", &file)?;
    let brand_name = req_str(brand_tbl, "name", &file)?;
    let brand_short_name = req_str(brand_tbl, "short_name", &file)?;

    let term_rows = req_table_array(&doc, "term", &file)?;
    let mut terms = Vec::with_capacity(term_rows.len());
    for row in term_rows {
        terms.push(VocabularyTerm {
            key: req_str(row, "key", &file)?,
            term: req_str(row, "term", &file)?,
            translate: row
                .get("translate")
                .and_then(TomlValue::as_bool)
                .unwrap_or(true),
            desc: req_str(row, "desc", &file)?,
        });
    }

    let forbidden_rows = opt_table_array(&doc, "forbidden");
    let mut forbidden = Vec::with_capacity(forbidden_rows.len());
    for row in forbidden_rows {
        forbidden.push(ForbiddenTerm {
            word: req_str(row, "word", &file)?,
            replacement: req_str(row, "replacement", &file)?,
        });
    }

    Ok(VocabularySpec {
        brand_name,
        brand_short_name,
        terms,
        forbidden,
    })
}

fn load_icons(path: &Path) -> Result<IconCatalogSpec, GenError> {
    let doc = parse_toml_file(path)?;
    let file = "contracts/interface/icons.toml".to_owned();
    let icon_rows = req_table_array(&doc, "icon", &file)?;
    let mut icons = Vec::with_capacity(icon_rows.len());
    for row in icon_rows {
        icons.push(IconSpec {
            key: req_str(row, "key", &file)?,
            lucide: req_str(row, "lucide", &file)?,
            mirror: row
                .get("mirror")
                .and_then(TomlValue::as_bool)
                .unwrap_or(false),
            same_as: opt_str(row, "same_as"),
        });
    }

    let harness_rows = opt_table_array(&doc, "harness_icon");
    let mut harnesses = Vec::with_capacity(harness_rows.len());
    for row in harness_rows {
        harnesses.push(HarnessIconSpec {
            id: req_str(row, "id", &file)?,
            display_name: req_str(row, "display_name", &file)?,
            vendor: opt_str(row, "vendor").unwrap_or_default(),
            kind: harness_kind(row, &file)?,
            aliases: opt_str_array(row, "aliases"),
            simple_icon: opt_str(row, "simple_icon").unwrap_or_default(),
            lucide: req_str(row, "lucide", &file)?,
            tone: opt_str(row, "tone").unwrap_or_else(|| "primary".to_owned()),
        });
    }

    let os_rows = opt_table_array(&doc, "os_icon");
    let mut operating_systems = Vec::with_capacity(os_rows.len());
    for row in os_rows {
        operating_systems.push(OsIconSpec {
            id: req_str(row, "id", &file)?,
            display_name: req_str(row, "display_name", &file)?,
            aliases: opt_str_array(row, "aliases"),
            simple_icon: opt_str(row, "simple_icon").unwrap_or_default(),
            lucide: req_str(row, "lucide", &file)?,
            tone: opt_str(row, "tone").unwrap_or_else(|| "primary".to_owned()),
        });
    }

    Ok(IconCatalogSpec {
        icons,
        harnesses,
        operating_systems,
    })
}

fn harness_kind(row: &BTreeMap<String, TomlValue>, file: &str) -> Result<String, GenError> {
    let kind = req_str(row, "kind", file)?;
    if kind == AGENT_KIND {
        return Err(GenError::Validation {
            file: file.to_owned(),
            detail: format!(
                "harness_icon '{}' is a coding agent: declare it in packs/catalogue/agents instead",
                opt_str(row, "id").unwrap_or_default()
            ),
        });
    }
    Ok(kind)
}

fn load_presentations(path: &Path) -> Result<Vec<PresentationSpec>, GenError> {
    let doc = parse_toml_file(path)?;
    let file = "contracts/interface/presentation.toml".to_owned();
    let rows = req_table_array(&doc, "entry", &file)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(PresentationSpec {
            enum_name: req_str(row, "enum", &file)?,
            value: req_str(row, "value", &file)?,
            label: req_str(row, "label", &file)?,
            description: opt_str(row, "description"),
            icon: req_str(row, "icon", &file)?,
            tone: req_str(row, "tone", &file)?,
        });
    }
    Ok(out)
}
