// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

// Compiles `contracts/proto` into one `FileDescriptorSet` at `$OUT_DIR/proto.binpb`, with imports
// and source info kept. Included by the build script of every crate that embeds the descriptor, so
// the set is a pure function of the `.proto` sources and no copy is committed.

use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

const PROTO_ROOT_REL: &str = "../../contracts/proto";
const PROTO_EXTENSION: &str = "proto";
const DESCRIPTOR_FILE: &str = "proto.binpb";

fn write_descriptor_set() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed={PROTO_ROOT_REL}");
    let proto_root = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?).join(PROTO_ROOT_REL);
    let mut files = Vec::new();
    collect_proto_files(&proto_root, &proto_root, &mut files)?;
    files.sort();
    if files.is_empty() {
        return Err(format!("no .proto files under {}", proto_root.display()).into());
    }
    let mut compiler = protox::Compiler::new([&proto_root])?;
    compiler.include_imports(true).include_source_info(true);
    compiler.open_files(&files)?;
    fs::write(
        PathBuf::from(env::var("OUT_DIR")?).join(DESCRIPTOR_FILE),
        compiler.encode_file_descriptor_set(),
    )?;
    Ok(())
}

fn collect_proto_files(
    root: &Path,
    dir: &Path,
    files: &mut Vec<String>,
) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_proto_files(root, &path, files)?;
        } else if path.extension().is_some_and(|ext| ext == PROTO_EXTENSION) {
            let relative = path.strip_prefix(root)?;
            let parts: Vec<&str> = relative
                .components()
                .map(|part| {
                    part.as_os_str()
                        .to_str()
                        .ok_or("proto path is not UTF-8")
                })
                .collect::<Result<_, _>>()?;
            files.push(parts.join("/"));
        }
    }
    Ok(())
}
