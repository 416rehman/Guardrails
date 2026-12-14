// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Rust tables rendered from the catalogue agent entries, checked in so the crates that read them
//! build without the catalogue loader (`P10`).

use std::fmt::Write as _;

use grdr_agents::{AgentCatalogue, NativeSandbox, SandboxDelegation};

use crate::emit_brand::generated_header;
use crate::model::InterfaceBundle;

const CATALOGUE_SOURCE: &str = "packs/catalogue/agents/*.yaml";
/// Keeps rustfmt from rewrapping a generated table, so the generator's `--check` and `cargo fmt`
/// agree on one layout.
const RUSTFMT_SKIP: &str = "#[rustfmt::skip]\n";

/// `grdr-model`: the fast-floor needles of the Essentials agent control rule.
#[must_use]
pub fn render_model_catalogue_rs(bundle: &InterfaceBundle, needles: &[&str]) -> String {
    let mut out = generated_header(bundle, CATALOGUE_SOURCE);
    push_doc(
        &mut out,
        "Paths, directory stems, and bare filenames matched whole-segment by the fast floors.",
    );
    push_str_const(
        &mut out,
        "pub(crate) const AGENT_CONTROL_FLOOR_NEEDLES",
        needles,
    );
    out
}

/// `grdr-fastpath`: the same floor needles, and every catalogue agent's names for rule scoping.
#[must_use]
pub fn render_fastpath_catalogue_rs(
    bundle: &InterfaceBundle,
    catalogue: &AgentCatalogue,
    needles: &[&str],
) -> String {
    let mut out = generated_header(bundle, CATALOGUE_SOURCE);
    push_doc(
        &mut out,
        "Paths, directory stems, and bare filenames matched whole-segment by the fast floors.",
    );
    push_str_const(
        &mut out,
        "pub(crate) const AGENT_CONTROL_FLOOR_NEEDLES",
        needles,
    );
    out.push('\n');
    push_doc(
        &mut out,
        "Each catalogue agent's id with its aliases and display name.",
    );
    out.push_str(RUSTFMT_SKIP);
    out.push_str("pub(crate) const AGENT_NAMES: &[(&str, &[&str])] = &[\n");
    for agent in catalogue.agents() {
        let mut names: Vec<&str> = agent.aliases.iter().map(String::as_str).collect();
        names.push(agent.name.as_str());
        let _ = writeln!(out, "    ({:?}, &{names:?}),", agent.id);
    }
    out.push_str("];\n");
    out
}

/// `grdr-sandbox-engine`: the environment variables that mark an agent session.
#[must_use]
pub fn render_env_markers_rs(bundle: &InterfaceBundle, catalogue: &AgentCatalogue) -> String {
    let mut markers: Vec<&str> = catalogue
        .agents()
        .iter()
        .flat_map(|agent| agent.routes.env_markers.iter().map(String::as_str))
        .collect();
    markers.sort_unstable();
    markers.dedup();
    let mut out = generated_header(bundle, CATALOGUE_SOURCE);
    push_doc(
        &mut out,
        "Environment variables the catalogue agents read their credentials or mode from.",
    );
    push_str_const(&mut out, "pub(crate) const CATALOGUE_ENV_MARKERS", &markers);
    out
}

/// `grdr-sensor-macos`: each agent's identity, routes and macOS sandbox choice.
#[must_use]
pub fn render_macos_harnesses_rs(bundle: &InterfaceBundle, catalogue: &AgentCatalogue) -> String {
    let header = generated_header(bundle, CATALOGUE_SOURCE);
    let mut out = format!(
        "{header}use crate::catalogue::{{DelegationPolicy, NativeSandboxKind, StaticHarnessSpec}};\n\n"
    );
    out.push_str(RUSTFMT_SKIP);
    out.push_str("pub(crate) const EMBEDDED_HARNESSES: &[StaticHarnessSpec] = &[\n");
    for a in catalogue.agents() {
        let signing_ids: Vec<&str> = a
            .hook
            .mdm_ids
            .plist_domain
            .iter()
            .map(String::as_str)
            .collect();
        let native_sandbox = match a.macos_sandbox.native_sandbox {
            NativeSandbox::Seatbelt => "Seatbelt",
            NativeSandbox::None => "None",
        };
        let delegation_mode = match a.macos_sandbox.delegation_mode {
            SandboxDelegation::Delegate => "Delegate",
            SandboxDelegation::WrapTools => "WrapTools",
            SandboxDelegation::WrapAgent => "WrapAgent",
        };
        let admin = a
            .routes
            .admin_config_paths
            .macos
            .as_ref()
            .map_or_else(|| "None".to_owned(), |p| format!("Some({p:?})"));
        let hook_config_rel = if a.hook.config_rel.is_empty() {
            "None".to_owned()
        } else {
            format!("Some({:?})", a.hook.config_rel)
        };
        let fields = [
            ("id", format!("{:?}", a.id)),
            ("aliases", str_slice(&a.aliases)),
            ("binaries", str_slice(&a.routes.binaries)),
            ("cmdline_markers", str_slice(&a.routes.cmdline_markers)),
            ("signing_ids", format!("&{signing_ids:?}")),
            (
                "native_sandbox",
                format!("NativeSandboxKind::{native_sandbox}"),
            ),
            (
                "delegation_mode",
                format!("DelegationPolicy::{delegation_mode}"),
            ),
            ("model_hosts", str_slice(&a.routes.net)),
            ("state_dirs", str_slice(&a.routes.state_dirs)),
            ("config_paths", str_slice(&a.routes.config_paths)),
            ("mcp_config_paths", str_slice(&a.routes.mcp_config_paths)),
            ("admin_config_path_macos", admin),
            (
                "transcript_dirs",
                str_slice(&a.routes.artifacts.transcripts),
            ),
            ("hook_config_rel", hook_config_rel),
        ];
        out.push_str("    StaticHarnessSpec {\n");
        for (name, value) in fields {
            let _ = writeln!(out, "        {name}: {value},");
        }
        out.push_str("    },\n");
    }
    out.push_str("];\n");
    out
}

fn push_doc(out: &mut String, text: &str) {
    let _ = writeln!(out, "/// {text}");
}

fn push_str_const(out: &mut String, decl: &str, items: &[&str]) {
    let _ = writeln!(out, "{decl}: &[&str] = &[");
    for item in items {
        let _ = writeln!(out, "    {item:?},");
    }
    out.push_str("];\n");
}

fn str_slice(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|s| format!("{s:?}")).collect();
    format!("&[{}]", quoted.join(", "))
}
