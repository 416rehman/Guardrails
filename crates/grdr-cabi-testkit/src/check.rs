// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Checked-in C header and ABI JSON verification and regeneration.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::ctype::{validate_header_name, validate_label};
use crate::desc::Abi;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SyncMode {
    Check,
    Write,
}

impl Abi {
    /// Writes the checked-in files into `dir` when `GRDR_WRITE_ABI=1`, otherwise fails on drift.
    pub fn check_files(&self, dir: &Path, file_stem: &str) -> Result<(), String> {
        let mode = if std::env::var("GRDR_WRITE_ABI").is_ok_and(|v| v == "1") {
            SyncMode::Write
        } else {
            SyncMode::Check
        };
        self.sync_files(dir, file_stem, mode)
    }

    pub(crate) fn sync_files(
        &self,
        dir: &Path,
        file_stem: &str,
        mode: SyncMode,
    ) -> Result<(), String> {
        validate_label(self.crate_name, "crate_name")?;
        validate_label(file_stem, "file_stem")?;
        validate_header_name(self.header_file)?;

        let outputs = [
            (format!("{file_stem}.abi.json"), self.render_json()?),
            (self.header_file.to_owned(), self.render_header()?),
        ];

        for (name, content) in outputs {
            let path = dir.join(&name);
            if mode == SyncMode::Write {
                fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
                fs::write(&path, &content).map_err(|e| format!("write {}: {e}", path.display()))?;
                continue;
            }
            let on_disk = match fs::read_to_string(&path) {
                Ok(text) => text,
                Err(err) if err.kind() == ErrorKind::NotFound => String::new(),
                Err(err) => return Err(format!("read {}: {err}", path.display())),
            };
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
