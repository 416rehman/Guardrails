// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Emits `grdr-model`'s `LiveTopic`: the live update topics the server publishes, from the same
//! `[[topic]]` rows that become the console's `LiveTopic` type (design/27 section 3.7).

use std::fmt::Write as _;

use crate::emit_brand::generated_header;
use crate::emit_routes_ts::pascal;
use crate::emit_rust::rust_str;
use crate::model::InterfaceBundle;

pub const LIVE_TOPIC_RS_PATH: &str = "crates/grdr-model/src/live_topic.rs";

pub fn render_live_topic_rs(bundle: &InterfaceBundle) -> String {
    let topics = &bundle.routes.registry.topics;
    let mut out = generated_header(bundle, "contracts/interface/routes.toml");
    out.push_str(concat!(
        "/// A topic a live update names, as written on the wire.\n",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]\n",
        "pub enum LiveTopic {\n",
    ));
    for topic in topics {
        let _ = writeln!(out, "    {},", pascal(&topic.id));
    }
    out.push_str("}\n\nimpl LiveTopic {\n");
    let _ = writeln!(out, "    pub const ALL: [Self; {}] = [", topics.len());
    for topic in topics {
        let _ = writeln!(out, "        Self::{},", pascal(&topic.id));
    }
    out.push_str("    ];\n\n");
    out.push_str(
        "    #[must_use]\n    pub const fn wire_name(self) -> &'static str {\n        match self {\n",
    );
    for topic in topics {
        let _ = writeln!(
            out,
            "            Self::{} => {},",
            pascal(&topic.id),
            rust_str(&topic.id)
        );
    }
    out.push_str("        }\n    }\n\n");
    out.push_str(
        "    #[must_use]\n    pub fn from_wire(raw: &str) -> Option<Self> {\n        match raw {\n",
    );
    for topic in topics {
        let _ = writeln!(
            out,
            "            {} => Some(Self::{}),",
            rust_str(&topic.id),
            pascal(&topic.id)
        );
    }
    out.push_str("            _ => None,\n        }\n    }\n}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::load_interface_bundle;
    use std::path::Path;

    #[test]
    fn every_topic_row_becomes_a_variant_with_its_wire_name() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("crate sits under <repo>/crates");
        let bundle = load_interface_bundle(root).expect("bundle");
        let text = render_live_topic_rs(&bundle);
        for topic in &bundle.routes.registry.topics {
            assert!(text.contains(&format!("Self::{} => \"{}\"", pascal(&topic.id), topic.id)));
        }
        assert!(text.contains("\"resync\" => Some(Self::Resync)"));
    }
}
