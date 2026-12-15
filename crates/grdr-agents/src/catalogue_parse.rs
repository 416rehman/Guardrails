// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! YAML map parsing helpers re-exported from `grdr-discover`, plus bounded filesystem YAML reader.

use std::path::Path;

use grdr_model::CodedError;
use grdr_ports::LocalFsPort;

pub(crate) use grdr_discover::catalogue_parse::{
    cat_err, opt_str, req_str, str_list, validate_slug_id,
};

const MAX_MANIFEST_BYTES: u64 = 1_048_576;

pub(crate) fn read_bounded_regular_yaml(
    path: &Path,
    fs: &dyn LocalFsPort,
) -> Result<String, CodedError> {
    fs.read_bounded_regular_string(path, MAX_MANIFEST_BYTES)
        .map_err(|e| cat_err("GRDR-AGENTS-0004", e))
}
