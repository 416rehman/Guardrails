// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Points the images the desktop embeds at the files the brand manifest's `[assets]` names.

use std::env;
use std::error::Error;
use std::fs;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn Error>> {
    let repo_root = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?)
        .join("..")
        .join("..");
    let manifest = repo_root.join(grdr_schema::brand::MANIFEST_PATH);
    println!("cargo:rerun-if-changed={}", manifest.display());
    let brand = grdr_schema::BrandManifest::parse_source(&fs::read_to_string(&manifest)?)?;
    let assets = &brand.assets;
    for (var, asset) in [
        ("GRDR_BRAND_MARK_PNG", &assets.icon_desktop_png),
        ("GRDR_BRAND_HERO_LIGHT_PNG", &assets.hero_light),
        ("GRDR_BRAND_HERO_DARK_PNG", &assets.hero_dark),
    ] {
        let path = repo_root.join(asset);
        if !path.is_file() {
            return Err(format!("brand asset {asset} is not a file").into());
        }
        println!("cargo:rerun-if-changed={}", path.display());
        println!("cargo:rustc-env={var}={}", path.display());
    }
    Ok(())
}
