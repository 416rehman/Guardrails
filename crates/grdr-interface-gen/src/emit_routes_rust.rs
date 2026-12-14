// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Emits `grdr-ui-model`'s `RouteId`: every local-console route (console realm, device
//! scope), shared by the desktop app, the tray and deep links (design/27 section 3.7).

use std::fmt::Write as _;

use crate::emit_brand::generated_header;
use crate::emit_routes_ts::pascal;
use crate::emit_rust::rust_str;
use crate::model::InterfaceBundle;
use crate::route_model::{Renderer, ResolvedRoute};

pub const ROUTE_ID_RS_PATH: &str = "crates/grdr-ui-model/src/route_id.rs";
const LOCAL_REALM: &str = "console";
const LOCAL_SCOPE: &str = "device";
const ARM_INDENT: &str = "            ";
const MAX_WIDTH: usize = 100;

pub fn render_route_id_rs(bundle: &InterfaceBundle) -> String {
    let routes: Vec<&ResolvedRoute> = bundle
        .routes
        .in_realm(LOCAL_REALM)
        .filter(|r| r.scopes.iter().any(|s| s == LOCAL_SCOPE))
        .collect();
    let variant = |id: &str| pascal(id);

    let mut out = generated_header(bundle, "contracts/interface/routes.toml");
    out.push_str(concat!(
        "use serde::{Deserialize, Serialize};\n\n",
        "/// A surface that renders console routes.\n",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]\n",
        "pub enum Renderer {\n",
    ));
    for renderer in Renderer::ALL {
        let _ = writeln!(out, "    {},", renderer.variant());
    }
    out.push_str(concat!(
        "}\n\n",
        "/// A local-console destination: one id for the web console, the desktop app, the tray\n",
        "/// and `grdr://open/<id>` deep links.\n",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]\n",
        "pub enum RouteId {\n",
    ));
    for route in &routes {
        let _ = writeln!(
            out,
            "    #[serde(rename = {})]\n    {},",
            rust_str(&route.spec.id),
            variant(&route.spec.id)
        );
    }
    out.push_str("}\n\nimpl RouteId {\n");
    let _ = writeln!(out, "    pub const ALL: [Self; {}] = [", routes.len());
    for route in &routes {
        let _ = writeln!(out, "        Self::{},", variant(&route.spec.id));
    }
    out.push_str("    ];\n\n");

    out.push_str("    /// The registry id, as written in `routes.toml` and in deep links.\n    #[must_use]\n    pub const fn as_id(self) -> &'static str {\n        match self {\n");
    for route in &routes {
        push_arm(
            &mut out,
            &format!("Self::{}", variant(&route.spec.id)),
            &rust_str(&route.spec.id),
        );
    }
    out.push_str("        }\n    }\n\n");

    out.push_str(
        "    #[must_use]\n    pub fn from_id(raw: &str) -> Option<Self> {\n        match raw {\n",
    );
    for route in &routes {
        push_arm(
            &mut out,
            &rust_str(&route.spec.id),
            &format!("Some(Self::{})", variant(&route.spec.id)),
        );
    }
    out.push_str("            _ => None,\n        }\n    }\n\n");

    out.push_str("    /// The route this one sits under, or `None` for a top-level destination.\n    #[must_use]\n    pub const fn parent(self) -> Option<Self> {\n        match self {\n");
    for route in &routes {
        let parent = route.parent_route.as_deref().map_or_else(
            || "None".to_owned(),
            |p| format!("Some(Self::{})", variant(p)),
        );
        push_arm(
            &mut out,
            &format!("Self::{}", variant(&route.spec.id)),
            &parent,
        );
    }
    out.push_str("        }\n    }\n\n");

    out.push_str("    /// The surfaces that render this route.\n    #[must_use]\n    pub const fn renderers(self) -> &'static [Renderer] {\n        match self {\n");
    for route in &routes {
        let list: Vec<String> = route
            .spec
            .renderers
            .iter()
            .map(|r| format!("Renderer::{}", r.variant()))
            .collect();
        push_arm(
            &mut out,
            &format!("Self::{}", variant(&route.spec.id)),
            &format!("&[{}]", list.join(", ")),
        );
    }
    out.push_str("        }\n    }\n}\n");
    out
}

/// One match arm, laid out the way rustfmt does so the checked-in file stays formatted:
/// on one line when it fits in 100 columns, otherwise as a block.
fn push_arm(out: &mut String, pattern: &str, expr: &str) {
    let line = format!("{ARM_INDENT}{pattern} => {expr},");
    if line.chars().count() <= MAX_WIDTH {
        out.push_str(&line);
        out.push('\n');
    } else {
        let _ = writeln!(
            out,
            "{ARM_INDENT}{pattern} => {{\n{ARM_INDENT}    {expr}\n{ARM_INDENT}}}"
        );
    }
}
