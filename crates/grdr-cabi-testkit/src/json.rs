// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Machine-readable JSON ABI renderer (`grdr.abi.v1alpha1`).

use std::fmt::Write as _;

use crate::ctype::{c_declaration, c_type, validate_ident, validate_label};
use crate::desc::{Abi, SCHEMA};

impl Abi {
    /// Renders the ABI description as formatted JSON (`grdr.abi.v1alpha1`).
    pub fn render_json(&self) -> Result<String, String> {
        validate_label(self.crate_name, "crate_name")?;
        let mut out = String::new();
        writeln!(out, "{{").map_err(fmt_err)?;
        writeln!(out, "  \"schema\": \"{SCHEMA}\",").map_err(fmt_err)?;
        writeln!(out, "  \"crate\": \"{}\",", self.crate_name).map_err(fmt_err)?;
        writeln!(out, "  \"pointer_width_bits\": 64,").map_err(fmt_err)?;
        writeln!(out, "  \"constants\": [").map_err(fmt_err)?;
        let mut constants = Vec::with_capacity(self.constants.len());
        for c in &self.constants {
            validate_ident(c.name, "constant")?;
            constants.push(format!(
                "    {{ \"name\": \"{}\", \"value\": {} }}",
                c.name, c.value
            ));
        }
        writeln!(out, "{}\n  ],", constants.join(",\n")).map_err(fmt_err)?;

        writeln!(out, "  \"enums\": [").map_err(fmt_err)?;
        let mut enums = Vec::with_capacity(self.enums.len());
        for e in &self.enums {
            validate_ident(e.name, "enum")?;
            validate_ident(e.repr, "enum repr")?;
            let mut variants = Vec::with_capacity(e.variants.len());
            for v in &e.variants {
                validate_ident(v.name, "enum variant")?;
                variants.push(format!(
                    "{{ \"name\": \"{}\", \"value\": {} }}",
                    v.name, v.value
                ));
            }
            enums.push(format!(
                "    {{ \"name\": \"{}\", \"repr\": \"{}\", \"variants\": [{}] }}",
                e.name,
                e.repr,
                variants.join(", ")
            ));
        }
        writeln!(out, "{}\n  ],", enums.join(",\n")).map_err(fmt_err)?;

        if !self.opaque_types.is_empty() {
            let mut opaque = Vec::with_capacity(self.opaque_types.len());
            for name in &self.opaque_types {
                validate_ident(name, "opaque type")?;
                opaque.push(format!("\"{name}\""));
            }
            writeln!(out, "  \"opaque_types\": [{}],", opaque.join(", ")).map_err(fmt_err)?;
        }

        writeln!(out, "  \"structs\": [").map_err(fmt_err)?;
        let mut structs = Vec::with_capacity(self.structs.len());
        for s in &self.structs {
            validate_ident(s.name, "struct")?;
            let mut fields = Vec::with_capacity(s.fields.len());
            for f in &s.fields {
                validate_ident(f.name, "struct field")?;
                let decl = c_declaration(f.rust_type, "")?;
                fields.push(format!(
                    "      {{ \"name\": \"{}\", \"c_type\": \"{}\", \"offset\": {}, \"size\": {} }}",
                    f.name,
                    decl.trim(),
                    f.offset,
                    f.size
                ));
            }
            structs.push(format!(
                "    {{\n      \"name\": \"{}\", \"size\": {}, \"align\": {},\n      \"fields\": [\n{}\n      ]\n    }}",
                s.name,
                s.size,
                s.align,
                fields.join(",\n")
            ));
        }
        writeln!(out, "{}\n  ],", structs.join(",\n")).map_err(fmt_err)?;

        writeln!(out, "  \"functions\": [").map_err(fmt_err)?;
        let mut functions = Vec::with_capacity(self.functions.len());
        for f in &self.functions {
            validate_ident(f.name, "function")?;
            let ret = c_type(f.returns)?;
            let mut params = Vec::with_capacity(f.params.len());
            for (ty, name) in &f.params {
                validate_ident(name, "parameter")?;
                params.push(format!(
                    "{{ \"name\": \"{name}\", \"c_type\": \"{}\" }}",
                    c_type(ty)?
                ));
            }
            functions.push(format!(
                "    {{ \"name\": \"{}\", \"returns\": \"{}\", \"params\": [{}] }}",
                f.name,
                ret,
                params.join(", ")
            ));
        }
        writeln!(out, "{}\n  ]\n}}", functions.join(",\n")).map_err(fmt_err)?;
        Ok(out)
    }
}

fn fmt_err(err: std::fmt::Error) -> String {
    format!("format error: {err}")
}
