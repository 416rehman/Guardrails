// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Builds the machine-checked ABI description of a C-ABI crate and renders it as JSON and as a C
//! header. Each crate declares its surface once with the macros below; the compiler ties every
//! declaration to the real function, struct field and enum variant, so the files cannot drift
//! from the code. `GRDR_WRITE_ABI=1` rewrites the checked-in files, any other run compares them.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const SPDX_ID: &str = concat!("SPDX-", "License-Identifier");

pub const SCHEMA: &str = "grdr.abi.v1alpha1";

pub struct ConstDesc {
    pub name: &'static str,
    pub value: u64,
}

pub struct VariantDesc {
    pub name: &'static str,
    pub value: i64,
}

pub struct EnumDesc {
    pub name: &'static str,
    pub repr: &'static str,
    pub variants: Vec<VariantDesc>,
}

pub struct FieldDesc {
    pub name: &'static str,
    pub rust_type: &'static str,
    pub offset: usize,
    pub size: usize,
}

pub struct StructDesc {
    pub name: &'static str,
    pub size: usize,
    pub align: usize,
    pub fields: Vec<FieldDesc>,
}

pub struct FuncDesc {
    pub name: &'static str,
    pub returns: &'static str,
    pub params: Vec<(&'static str, &'static str)>,
}

pub struct Abi {
    pub crate_name: &'static str,
    pub header_file: &'static str,
    pub guard: &'static str,
    pub constants: Vec<ConstDesc>,
    pub enums: Vec<EnumDesc>,
    /// Types the caller only holds by pointer; the header declares them incomplete.
    pub opaque_types: Vec<&'static str>,
    pub structs: Vec<StructDesc>,
    pub functions: Vec<FuncDesc>,
}

#[macro_export]
macro_rules! abi_fn {
    ($f:ident($($p:ident: $t:ty),* $(,)?) -> $r:ty) => {{
        let _: unsafe extern "C" fn($($t),*) -> $r = $f;
        $crate::abi_support::FuncDesc {
            name: stringify!($f),
            returns: stringify!($r),
            params: vec![$((stringify!($t), stringify!($p))),*],
        }
    }};
}

#[macro_export]
macro_rules! abi_struct {
    ($s:ident { $($f:ident: $t:ty),* $(,)? }) => {{
        let _ = |v: &$s| {
            let $s { $($f: _),* } = v;
            $( let _: &$t = &v.$f; )*
        };
        $crate::abi_support::StructDesc {
            name: stringify!($s),
            size: core::mem::size_of::<$s>(),
            align: core::mem::align_of::<$s>(),
            fields: vec![$($crate::abi_support::FieldDesc {
                name: stringify!($f),
                rust_type: stringify!($t),
                offset: core::mem::offset_of!($s, $f),
                size: core::mem::size_of::<$t>(),
            }),*],
        }
    }};
}

#[macro_export]
macro_rules! abi_enum {
    ($e:ident : $repr:ident { $($v:ident => $c:literal),* $(,)? }) => {{
        let _ = |v: $e| match v {
            $( $e::$v => () ),*
        };
        $crate::abi_support::EnumDesc {
            name: stringify!($e),
            repr: stringify!($repr),
            variants: vec![$($crate::abi_support::VariantDesc {
                name: $c,
                value: i64::from($e::$v as $repr),
            }),*],
        }
    }};
}

fn c_type(rust: &str) -> String {
    let rust = rust.trim();
    if let Some(rest) = rust.strip_prefix("*const ") {
        return format!("const {}*", c_type(rest));
    }
    if let Some(rest) = rust.strip_prefix("*mut ") {
        return format!("{}*", c_type(rest));
    }
    match rust {
        "()" => "void".into(),
        "u8" => "uint8_t".into(),
        "u16" => "uint16_t".into(),
        "u32" => "uint32_t".into(),
        "u64" => "uint64_t".into(),
        "i8" => "int8_t".into(),
        "i16" => "int16_t".into(),
        "i32" => "int32_t".into(),
        "i64" => "int64_t".into(),
        "usize" => "size_t".into(),
        "c_char" => "char".into(),
        other => {
            assert!(
                other.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
                "no C type for `{other}`"
            );
            other.into()
        }
    }
}

/// `name` declared with a Rust type, which may be a fixed-size array.
fn c_declaration(rust: &str, name: &str) -> String {
    let rust = rust.trim();
    if let Some((element, len)) = rust
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .and_then(|inner| inner.rsplit_once(';'))
    {
        return c_declaration(element, &format!("{name}[{}]", len.trim()));
    }
    format!("{} {name}", c_type(rust))
}

impl Abi {
    pub fn render_json(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "  \"schema\": \"{SCHEMA}\",");
        let _ = writeln!(out, "  \"crate\": \"{}\",", self.crate_name);
        let _ = writeln!(out, "  \"pointer_width_bits\": 64,");
        let _ = writeln!(out, "  \"constants\": [");
        let constants: Vec<String> = self
            .constants
            .iter()
            .map(|c| format!("    {{ \"name\": \"{}\", \"value\": {} }}", c.name, c.value))
            .collect();
        let _ = writeln!(out, "{}\n  ],", constants.join(",\n"));
        let _ = writeln!(out, "  \"enums\": [");
        let enums: Vec<String> = self
            .enums
            .iter()
            .map(|e| {
                let variants: Vec<String> = e
                    .variants
                    .iter()
                    .map(|v| format!("{{ \"name\": \"{}\", \"value\": {} }}", v.name, v.value))
                    .collect();
                format!(
                    "    {{ \"name\": \"{}\", \"repr\": \"{}\", \"variants\": [{}] }}",
                    e.name,
                    e.repr,
                    variants.join(", ")
                )
            })
            .collect();
        let _ = writeln!(out, "{}\n  ],", enums.join(",\n"));
        if !self.opaque_types.is_empty() {
            let opaque: Vec<String> = self
                .opaque_types
                .iter()
                .map(|name| format!("\"{name}\""))
                .collect();
            let _ = writeln!(out, "  \"opaque_types\": [{}],", opaque.join(", "));
        }
        let _ = writeln!(out, "  \"structs\": [");
        let structs: Vec<String> = self
            .structs
            .iter()
            .map(|s| {
                let fields: Vec<String> = s
                    .fields
                    .iter()
                    .map(|f| {
                        format!(
                            "      {{ \"name\": \"{}\", \"c_type\": \"{}\", \"offset\": {}, \"size\": {} }}",
                            f.name,
                            c_declaration(f.rust_type, "").trim(),
                            f.offset,
                            f.size
                        )
                    })
                    .collect();
                format!(
                    "    {{\n      \"name\": \"{}\", \"size\": {}, \"align\": {},\n      \"fields\": [\n{}\n      ]\n    }}",
                    s.name,
                    s.size,
                    s.align,
                    fields.join(",\n")
                )
            })
            .collect();
        let _ = writeln!(out, "{}\n  ],", structs.join(",\n"));
        let _ = writeln!(out, "  \"functions\": [");
        let functions: Vec<String> = self
            .functions
            .iter()
            .map(|f| {
                let params: Vec<String> = f
                    .params
                    .iter()
                    .map(|(ty, name)| {
                        format!("{{ \"name\": \"{name}\", \"c_type\": \"{}\" }}", c_type(ty))
                    })
                    .collect();
                format!(
                    "    {{ \"name\": \"{}\", \"returns\": \"{}\", \"params\": [{}] }}",
                    f.name,
                    c_type(f.returns),
                    params.join(", ")
                )
            })
            .collect();
        let _ = writeln!(out, "{}\n  ]\n}}", functions.join(",\n"));
        out
    }

    pub fn render_header(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "// {SPDX_ID}: Apache-2.0");
        let _ = writeln!(out, "// SPDX-FileCopyrightText: The Guardrails ADR Authors");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "/* Generated by `GRDR_WRITE_ABI=1 cargo test -p {} --test abi`. Do not edit. */",
            self.crate_name
        );
        let _ = writeln!(out, "#ifndef {}\n#define {}\n", self.guard, self.guard);
        let _ = writeln!(out, "#include <stddef.h>\n#include <stdint.h>\n");
        let _ = writeln!(out, "#ifdef __cplusplus\nextern \"C\" {{\n#endif\n");
        for c in &self.constants {
            let _ = writeln!(out, "#define {} {}u", c.name, c.value);
        }
        if !self.constants.is_empty() {
            let _ = writeln!(out);
        }
        for e in &self.enums {
            let _ = writeln!(out, "/* Passed across the ABI as {}. */", c_type(e.repr));
            let _ = writeln!(out, "typedef enum {} {{", e.name);
            let lines: Vec<String> = e
                .variants
                .iter()
                .map(|v| format!("    {} = {}", v.name, v.value))
                .collect();
            let _ = writeln!(out, "{}\n}} {};\n", lines.join(",\n"), e.name);
        }
        for name in &self.opaque_types {
            let _ = writeln!(out, "typedef struct {name} {name};\n");
        }
        for s in &self.structs {
            let _ = writeln!(out, "typedef struct {} {{", s.name);
            for f in &s.fields {
                let _ = writeln!(out, "    {};", c_declaration(f.rust_type, f.name));
            }
            let _ = writeln!(out, "}} {};\n", s.name);
        }
        for f in &self.functions {
            let params: Vec<String> = f
                .params
                .iter()
                .map(|(ty, name)| c_declaration(ty, name))
                .collect();
            let params = if params.is_empty() {
                "void".to_owned()
            } else {
                params.join(",\n    ")
            };
            let _ = writeln!(out, "{} {}(\n    {});\n", c_type(f.returns), f.name, params);
        }
        let _ = writeln!(out, "#ifdef __cplusplus\n}}\n#endif\n\n#endif");
        out
    }

    /// Writes the checked-in files when `GRDR_WRITE_ABI=1`, otherwise fails on any difference.
    pub fn check_files(&self, file_stem: &str) -> Result<(), String> {
        let dir: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/abi");
        let outputs = [
            (format!("{file_stem}.abi.json"), self.render_json()),
            (self.header_file.to_owned(), self.render_header()),
        ];
        for (name, content) in outputs {
            let path = dir.join(&name);
            if std::env::var("GRDR_WRITE_ABI").is_ok_and(|v| v == "1") {
                fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
                fs::write(&path, &content).map_err(|e| format!("write {}: {e}", path.display()))?;
                continue;
            }
            let on_disk = fs::read_to_string(&path).unwrap_or_default();
            if on_disk.replace("\r\n", "\n") != content {
                return Err(format!(
                    "{name} is stale: run `GRDR_WRITE_ABI=1 cargo test -p {} --test abi`",
                    self.crate_name
                ));
            }
        }
        Ok(())
    }
}
