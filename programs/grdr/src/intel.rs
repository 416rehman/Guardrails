// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `grdr intel status|lookup|import|export|off` CLI commands backed by `grdr-intel`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Subcommand, ValueEnum};
use grdr_intel::CODE_INTEL_INVALID_RECORD;
use grdr_intel::codecs::{
    decode_misp_event, decode_stix_bundle_resilient, decode_taxii_envelope_resilient,
    encode_misp_event, encode_osv_record, encode_stix_bundle_at,
};
use grdr_intel::index::{IntelCircuitBreaker, IntelIndex, ReputationVerdict};
use grdr_intel::pack::validate_intel_pack_json;
use grdr_intel::record::{GrdrIntelId, IntelRecord};
use grdr_model::Mode;

#[path = "intel_state.rs"]
mod intel_state;

use self::intel_state::{
    ImportOutput, IntelCliError, LookupOutput, OffOutput, StatusOutput, build_index,
    derive_misp_record_id, load_state, parse_observable_kind, save_state, state_file_path,
    wrap_records_as_pack,
};
use crate::cli_contract::emit_json_success;
use crate::cli_term::ExitStatusCode;
use crate::fs_safe::{atomic_write_bytes, read_bounded_utf8};

const MAX_INTEL_INPUT_BYTES: u64 = 24 * 1024 * 1024;
const DEFAULT_EXPORT_BUNDLE_ID: &str = "bundle--grdr-local-export";
const DEFAULT_EXPORT_TIMESTAMP: &str = "2026-01-01T00:00:00Z";

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum IntelImportFormat {
    Pack,
    Stix,
    Taxii,
    Misp,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum IntelExportFormat {
    Json,
    Stix,
    Misp,
    Osv,
}

#[derive(Debug, Subcommand)]
pub(crate) enum IntelCommand {
    /// Show local threat intelligence status, counts, and index digest.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Look up an observable against imported local threat intelligence packs.
    Lookup {
        /// Observable kind (domain, ip, url, purl, sha256, cve, ghsa, signer).
        kind: String,
        /// Observable value to check.
        value: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Import a threat intelligence pack or STIX/TAXII/MISP payload into local state.
    Import {
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = IntelImportFormat::Pack)]
        format: IntelImportFormat,
        #[arg(long, default_value = "local-import")]
        org: String,
        #[arg(long)]
        record_id: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Export imported local threat intelligence records (`-` writes to stdout).
    Export {
        output: String,
        #[arg(long, value_enum, default_value_t = IntelExportFormat::Json)]
        format: IntelExportFormat,
        #[arg(long, default_value = DEFAULT_EXPORT_BUNDLE_ID)]
        bundle_id: String,
        #[arg(long, default_value = DEFAULT_EXPORT_TIMESTAMP)]
        timestamp: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Disable local threat intelligence evaluation without deleting imported packs.
    Off {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

impl IntelCommand {
    pub(crate) const fn verb(&self) -> &'static str {
        match self {
            Self::Status { .. } => "status",
            Self::Lookup { .. } => "lookup",
            Self::Import { .. } => "import",
            Self::Export { .. } => "export",
            Self::Off { .. } => "off",
        }
    }
}

pub(crate) fn handle_intel_command(action: IntelCommand) -> ExitCode {
    let result = match action {
        IntelCommand::Status { state_dir, json } => run_status(state_dir.as_deref(), json),
        IntelCommand::Lookup {
            kind,
            value,
            state_dir,
            json,
        } => run_lookup(&kind, &value, state_dir.as_deref(), json),
        IntelCommand::Import {
            path,
            format,
            org,
            record_id,
            state_dir,
            json,
        } => run_import(
            &path,
            format,
            &org,
            record_id.as_deref(),
            state_dir.as_deref(),
            json,
        ),
        IntelCommand::Export {
            output,
            format,
            bundle_id,
            timestamp,
            state_dir,
        } => run_export(
            &output,
            format,
            &bundle_id,
            &timestamp,
            state_dir.as_deref(),
        ),
        IntelCommand::Off { state_dir, json } => run_off(state_dir.as_deref(), json),
    };
    match result {
        Ok(code) => code,
        Err(err) => {
            let (msg, code) = err.into_parts();
            eprintln!("{msg}");
            code.into_exit_code()
        }
    }
}

fn run_status(state_dir: Option<&Path>, json: bool) -> Result<ExitCode, IntelCliError> {
    let path = state_file_path(state_dir)?;
    let state = load_state(&path)?;
    let index = build_index(&state)?;
    let record_count = state.packs.iter().map(|p| p.records.len()).sum();
    let out = StatusOutput {
        enabled: !state.disabled,
        epoch: state.epoch,
        pack_count: state.packs.len(),
        record_count,
        state_digest: index.as_ref().map(IntelIndex::state_digest_hex),
    };
    if json {
        return Ok(emit_json_success(
            "intel.status",
            out,
            None,
            ExitStatusCode::Success,
        ));
    }
    println!(
        "intel: enabled={} epoch={} packs={} records={} digest={}",
        out.enabled,
        out.epoch,
        out.pack_count,
        out.record_count,
        out.state_digest.as_deref().unwrap_or("none")
    );
    Ok(ExitStatusCode::Success.into_exit_code())
}

fn run_lookup(
    kind_raw: &str,
    value: &str,
    state_dir: Option<&Path>,
    json: bool,
) -> Result<ExitCode, IntelCliError> {
    let kind = parse_observable_kind(kind_raw)?;
    let path = state_file_path(state_dir)?;
    let state = load_state(&path)?;
    if state.disabled {
        let out = LookupOutput {
            enabled: false,
            kind: format!("{kind:?}"),
            value: value.to_owned(),
            verdict: "disabled".into(),
            tier: "none".into(),
            effective_mode: None,
            guard_list_protected: false,
            record_id: None,
        };
        if json {
            return Ok(emit_json_success(
                "intel.lookup",
                out,
                None,
                ExitStatusCode::Success,
            ));
        }
        println!("intel disabled: verdict=disabled");
        return Ok(ExitStatusCode::Success.into_exit_code());
    }
    let Some(index) = build_index(&state)? else {
        let out = LookupOutput {
            enabled: true,
            kind: format!("{kind:?}"),
            value: value.to_owned(),
            verdict: "unrated".into(),
            tier: "fuse_reject".into(),
            effective_mode: None,
            guard_list_protected: false,
            record_id: None,
        };
        if json {
            return Ok(emit_json_success(
                "intel.lookup",
                out,
                None,
                ExitStatusCode::Success,
            ));
        }
        println!("verdict=unrated tier=fuse_reject");
        return Ok(ExitStatusCode::Success.into_exit_code());
    };
    let mut breaker = IntelCircuitBreaker::default();
    let outcome = index
        .lookup_with_tier(kind, value, "local-cli", 0, Mode::Block, &mut breaker)
        .map_err(|e| IntelCliError::State(e.to_string()))?;
    let (verdict_label, effective_mode, guarded, record_id) = match &outcome.verdict {
        ReputationVerdict::Unrated => ("unrated", None, false, None),
        ReputationVerdict::Withdrawn => ("withdrawn", None, false, None),
        ReputationVerdict::Malicious(m) => (
            "malicious",
            Some(format!("{:?}", m.effective_mode)),
            m.guard_list_protected,
            Some(m.entry.record_id.clone()),
        ),
        ReputationVerdict::Suspicious(m) => (
            "suspicious",
            Some(format!("{:?}", m.effective_mode)),
            m.guard_list_protected,
            Some(m.entry.record_id.clone()),
        ),
        ReputationVerdict::Vulnerable(m) => (
            "vulnerable",
            Some(format!("{:?}", m.effective_mode)),
            m.guard_list_protected,
            Some(m.entry.record_id.clone()),
        ),
    };
    let out = LookupOutput {
        enabled: true,
        kind: format!("{kind:?}"),
        value: value.to_owned(),
        verdict: verdict_label.into(),
        tier: format!("{:?}", outcome.tier),
        effective_mode,
        guard_list_protected: guarded,
        record_id,
    };
    if json {
        return Ok(emit_json_success(
            "intel.lookup",
            out,
            None,
            ExitStatusCode::Success,
        ));
    }
    println!(
        "verdict={} tier={} mode={} guarded={} record={}",
        out.verdict,
        out.tier,
        out.effective_mode.as_deref().unwrap_or("none"),
        out.guard_list_protected,
        out.record_id.as_deref().unwrap_or("none")
    );
    Ok(ExitStatusCode::Success.into_exit_code())
}

fn run_import(
    input_path: &Path,
    format: IntelImportFormat,
    org: &str,
    record_id: Option<&str>,
    state_dir: Option<&Path>,
    json: bool,
) -> Result<ExitCode, IntelCliError> {
    let raw = read_bounded_utf8(input_path, MAX_INTEL_INPUT_BYTES)
        .map_err(|e| IntelCliError::State(e.to_string()))?;
    let (pack, skipped_unsupported, skipped_tlp_red, skipped_invalid) = match format {
        IntelImportFormat::Pack => (
            validate_intel_pack_json(&raw).map_err(|e| IntelCliError::Usage(e.to_string()))?,
            0,
            0,
            0,
        ),
        IntelImportFormat::Stix => {
            let report = decode_stix_bundle_resilient(&raw, org)
                .map_err(|e| IntelCliError::Usage(e.to_string()))?;
            let pack = wrap_records_as_pack("grdr.intel.local-stix", report.records)?;
            (
                pack,
                report.skipped_unsupported,
                report.skipped_tlp_red,
                report.skipped_invalid,
            )
        }
        IntelImportFormat::Taxii => {
            let (_, report) = decode_taxii_envelope_resilient(&raw, org)
                .map_err(|e| IntelCliError::Usage(e.to_string()))?;
            (
                wrap_records_as_pack("grdr.intel.local-taxii", report.records)?,
                report.skipped_unsupported,
                report.skipped_tlp_red,
                report.skipped_invalid,
            )
        }
        IntelImportFormat::Misp => {
            let parsed_id = match record_id {
                Some(explicit) => {
                    GrdrIntelId::parse(explicit).map_err(|e| IntelCliError::Usage(e.to_string()))?
                }
                None => derive_misp_record_id(&raw)?,
            };
            let rec = decode_misp_event(&raw, parsed_id.as_str())
                .map_err(|e| IntelCliError::Usage(e.to_string()))?;
            (
                wrap_records_as_pack("grdr.intel.local-misp", vec![rec])?,
                0,
                0,
                0,
            )
        }
    };
    let path = state_file_path(state_dir)?;
    let mut state = load_state(&path)?;
    state.epoch = state.epoch.saturating_add(1);
    let imported_records = pack.records.len();
    let pack_id = pack.manifest.pack_id.clone();
    state.packs.push(pack);
    let digest = build_index(&state)?
        .map(|i| i.state_digest_hex())
        .unwrap_or_default();
    save_state(&path, &state)?;
    let out = ImportOutput {
        pack_id,
        imported_records,
        skipped_unsupported,
        skipped_tlp_red,
        skipped_invalid,
        epoch: state.epoch,
        state_digest: digest,
    };
    if json {
        return Ok(emit_json_success(
            "intel.import",
            out,
            None,
            ExitStatusCode::Success,
        ));
    }
    println!(
        "imported pack={} records={} skipped_unsupported={} skipped_tlp_red={} skipped_invalid={} epoch={} digest={}",
        out.pack_id,
        out.imported_records,
        out.skipped_unsupported,
        out.skipped_tlp_red,
        out.skipped_invalid,
        out.epoch,
        out.state_digest
    );
    Ok(ExitStatusCode::Success.into_exit_code())
}

fn run_export(
    output: &str,
    format: IntelExportFormat,
    bundle_id: &str,
    timestamp: &str,
    state_dir: Option<&Path>,
) -> Result<ExitCode, IntelCliError> {
    let path = state_file_path(state_dir)?;
    let state = load_state(&path)?;
    let records: Vec<IntelRecord> = state
        .packs
        .iter()
        .flat_map(|p| p.records.iter().cloned())
        .collect();
    let value = match format {
        IntelExportFormat::Json => serde_json::json!({ "records": records }),
        IntelExportFormat::Stix => encode_stix_bundle_at(&records, bundle_id, timestamp),
        IntelExportFormat::Misp => {
            let events: Vec<serde_json::Value> = records.iter().map(encode_misp_event).collect();
            serde_json::json!({ "events": events })
        }
        IntelExportFormat::Osv => {
            let advisories: Vec<serde_json::Value> =
                records.iter().map(encode_osv_record).collect();
            serde_json::json!({ "advisories": advisories })
        }
    };
    let rendered = serde_json::to_string_pretty(&value).map_err(|_| {
        IntelCliError::State(format!(
            "{CODE_INTEL_INVALID_RECORD}: failed serializing exported intel"
        ))
    })?;
    if output == "-" {
        println!("{rendered}");
    } else {
        atomic_write_bytes(Path::new(output), rendered.as_bytes(), true)
            .map_err(|e| IntelCliError::State(e.to_string()))?;
    }
    Ok(ExitStatusCode::Success.into_exit_code())
}

fn run_off(state_dir: Option<&Path>, json: bool) -> Result<ExitCode, IntelCliError> {
    let path = state_file_path(state_dir)?;
    let mut state = load_state(&path)?;
    state.disabled = true;
    save_state(&path, &state)?;
    let out = OffOutput {
        enabled: false,
        pack_count: state.packs.len(),
    };
    if json {
        return Ok(emit_json_success(
            "intel.off",
            out,
            None,
            ExitStatusCode::Success,
        ));
    }
    println!("intel disabled (packs preserved: {})", out.pack_count);
    Ok(ExitStatusCode::Success.into_exit_code())
}

#[cfg(test)]
mod tests {
    use super::intel_state::INTEL_STATE_FILE;
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-intel-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cli_intel_import_status_lookup_export_and_off_roundtrip() {
        let dir = temp_dir("flow");
        let pack_file = dir.join("pack.json");
        std::fs::write(
            &pack_file,
            include_str!("../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json"),
        )
        .unwrap();

        let code = run_import(
            &pack_file,
            IntelImportFormat::Pack,
            "local-test",
            Some("GRDRI-2026-00001"),
            Some(&dir),
            false,
        )
        .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);

        assert_eq!(run_status(Some(&dir), false).unwrap(), ExitCode::SUCCESS);
        assert_eq!(
            run_lookup(
                "purl",
                "pkg:npm/guardrails-fake-helper@1.0.5",
                Some(&dir),
                false
            )
            .unwrap(),
            ExitCode::SUCCESS
        );

        let stix_out = dir.join("exported.stix.json");
        assert_eq!(
            run_export(
                stix_out.to_str().unwrap(),
                IntelExportFormat::Stix,
                "bundle--test",
                "2026-12-20T00:00:00Z",
                Some(&dir)
            )
            .unwrap(),
            ExitCode::SUCCESS
        );
        let exported = std::fs::read_to_string(&stix_out).unwrap();
        assert!(exported.contains("\"type\": \"bundle\""));
        assert!(exported.contains("2026-12-20T00:00:00Z"));

        assert_eq!(run_off(Some(&dir), false).unwrap(), ExitCode::SUCCESS);
        let st = load_state(&dir.join(INTEL_STATE_FILE)).unwrap();
        assert!(st.disabled);

        let id_a = derive_misp_record_id(r#"{"Event":{"info":"a"}}"#).unwrap();
        let id_b = derive_misp_record_id(r#"{"Event":{"info":"b"}}"#).unwrap();
        assert_ne!(id_a, id_b);
        assert!(serde_json::from_str::<intel_state::LocalIntelState>(r#"{"typo":1}"#).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
