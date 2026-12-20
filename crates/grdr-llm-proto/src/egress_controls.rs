// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Egress rules shared by the proxy and tool broker.

use std::collections::BTreeSet;

use grdr_model::eval::ObligationKind;
use grdr_model::{ObligationSupport, Verdict};
use serde::Deserialize;

use crate::ProtoError;

const DEFAULT_MANIFEST: &str = include_str!("../schemas/egress_controls.json");
const SINGLE_FILE_TARGET_KEYS: &[&str] = &[
    "path",
    "file_path",
    "file",
    "target",
    "target_path",
    "source_path",
    "dest_path",
    "destination",
    "from",
    "to",
    "old_path",
    "new_path",
];
const LIST_FILE_TARGET_KEYS: &[&str] = &["paths", "files", "file_paths", "targets"];
const SYNTHETIC_TARGET_PREFIXES: &[&str] = &["production-target:"];

#[derive(Debug, Clone, Deserialize)]
struct ClipboardCommandRule {
    id: String,
    binary: String,
    #[serde(default)]
    arg_patterns: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ClipboardReadExclusion {
    binary: String,
    #[serde(default)]
    arg_patterns: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct EgressControlsManifest {
    schema_version: u32,
    clipboard_write_commands: Vec<ClipboardCommandRule>,
    #[serde(default)]
    clipboard_read_only_exclusions: Vec<ClipboardReadExclusion>,
    #[serde(default)]
    default_production_target_prefixes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardUiActSignal {
    pub rule_id: String,
    pub binary: String,
    pub target: String,
}

#[derive(Debug, Clone)]
pub struct EgressControls {
    manifest: EgressControlsManifest,
    production_targets: BTreeSet<String>,
}

impl EgressControls {
    pub fn try_new() -> Result<Self, ProtoError> {
        let manifest: EgressControlsManifest =
            serde_json::from_str(DEFAULT_MANIFEST).map_err(|error| {
                ProtoError::Parse(format!("invalid egress controls manifest: {error}"))
            })?;
        if manifest.schema_version != 1 {
            return Err(ProtoError::Parse(
                "unsupported egress controls manifest schema version".into(),
            ));
        }
        Ok(Self {
            manifest,
            production_targets: BTreeSet::new(),
        })
    }

    pub fn add_production_target(&mut self, target: &str) {
        let normalized = target.trim().to_ascii_lowercase();
        if !normalized.is_empty() {
            self.production_targets.insert(normalized);
        }
    }

    #[must_use]
    pub fn is_production_target(&self, target: &str) -> bool {
        let lower = target.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return false;
        }
        let host = extract_host_from_target(&lower);
        self.manifest
            .default_production_target_prefixes
            .iter()
            .any(|prefix| {
                let prefix = prefix.to_ascii_lowercase();
                lower.starts_with(&prefix) || host.starts_with(&prefix)
            })
            || self
                .production_targets
                .iter()
                .any(|registered| lower.contains(registered))
    }

    /// Returns structural evidence using the first eight bytes of a caller-provided keyed digest.
    #[must_use]
    pub fn clipboard_write_signal(
        &self,
        command_or_args: &str,
        keyed_digest: impl FnOnce(&[u8]) -> [u8; 32],
    ) -> Option<ClipboardUiActSignal> {
        let lower = command_or_args.to_ascii_lowercase();
        for segment in lower.split([';', '|', '&', '\n', '\r']) {
            let words: Vec<&str> = segment
                .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')'))
                .filter(|word| !word.is_empty())
                .collect();
            for rule in &self.manifest.clipboard_write_commands {
                let binary = rule.binary.to_ascii_lowercase();
                if !words
                    .iter()
                    .any(|word| word.rsplit(['/', '\\']).next() == Some(binary.as_str()))
                    || !matches_arg_patterns(&words, &rule.arg_patterns)
                    || self
                        .manifest
                        .clipboard_read_only_exclusions
                        .iter()
                        .any(|exclusion| {
                            exclusion.binary.eq_ignore_ascii_case(&binary)
                                && matches_arg_patterns(&words, &exclusion.arg_patterns)
                        })
                {
                    continue;
                }
                let digest = keyed_digest(command_or_args.as_bytes());
                let prefix = u64::from_be_bytes(*digest.first_chunk()?);
                let target = format!("clipboard-write:{}#{prefix:016x}", rule.binary);
                return Some(ClipboardUiActSignal {
                    rule_id: rule.id.clone(),
                    binary: rule.binary.clone(),
                    target,
                });
            }
        }
        None
    }
}

pub fn enforce_snapshot_obligation(
    support: ObligationSupport,
    obligations: &[ObligationKind],
    verdict: Verdict,
    reason: &str,
) -> Result<Verdict, (&'static str, String)> {
    if support == ObligationSupport::Unsupported && obligations.contains(&ObligationKind::Snapshot)
    {
        return Err(("policy.obligation-unmet", reason.to_owned()));
    }
    Ok(verdict)
}

/// Returns true when `raw` is empty, contains control bytes, is a URL, or carries a synthetic
/// routing prefix rather than a workspace file path.
#[must_use]
pub fn is_synthetic_or_url_target(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return true;
    }
    if trimmed.contains("://") {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    SYNTHETIC_TARGET_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

/// Extracts concrete file path targets structurally from a JSON tool argument payload.
/// Skips non-file URLs, synthetic prefixes, and empty strings, preserving order without duplicates.
/// Returns an error on `file://` URIs or when nesting depth or distinct target count exceeds the
/// safety bound.
pub fn extract_file_targets_from_json(
    value: &serde_json::Value,
) -> Result<Vec<String>, &'static str> {
    const MAX_DEPTH: usize = 8;
    const MAX_TARGETS: usize = 256;
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    collect_file_targets(value, 0, MAX_DEPTH, MAX_TARGETS, &mut seen, &mut out)?;
    Ok(out)
}

fn push_file_target(
    raw: &str,
    max_targets: usize,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<String>,
) -> Result<(), &'static str> {
    let trimmed = raw.trim();
    if trimmed.to_ascii_lowercase().starts_with("file://") {
        return Err("file:// URI targets are unsupported for snapshot capture");
    }
    if is_synthetic_or_url_target(trimmed) {
        return Ok(());
    }
    if seen.contains(trimmed) {
        return Ok(());
    }
    if out.len() >= max_targets {
        return Err("file target count exceeds maximum limit");
    }
    seen.insert(trimmed.to_owned());
    out.push(trimmed.to_owned());
    Ok(())
}

fn collect_file_targets(
    value: &serde_json::Value,
    depth: usize,
    max_depth: usize,
    max_targets: usize,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<String>,
) -> Result<(), &'static str> {
    if depth > max_depth {
        return Err("file target nesting exceeds maximum depth");
    }
    let Some(obj) = value.as_object() else {
        return Ok(());
    };
    for (key, val) in obj {
        let lower = key.to_ascii_lowercase();
        if SINGLE_FILE_TARGET_KEYS.contains(&lower.as_str()) {
            if let Some(s) = val.as_str() {
                push_file_target(s, max_targets, seen, out)?;
            }
        } else if LIST_FILE_TARGET_KEYS.contains(&lower.as_str()) {
            if let Some(arr) = val.as_array() {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        push_file_target(s, max_targets, seen, out)?;
                    } else if item.is_object() {
                        collect_file_targets(
                            item,
                            depth.saturating_add(1),
                            max_depth,
                            max_targets,
                            seen,
                            out,
                        )?;
                    }
                }
            }
        } else if val.is_object() {
            collect_file_targets(
                val,
                depth.saturating_add(1),
                max_depth,
                max_targets,
                seen,
                out,
            )?;
        } else if let Some(arr) = val.as_array() {
            for item in arr {
                if item.is_object() {
                    collect_file_targets(
                        item,
                        depth.saturating_add(1),
                        max_depth,
                        max_targets,
                        seen,
                        out,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn matches_arg_patterns(words: &[&str], patterns: &[String]) -> bool {
    patterns.is_empty()
        || patterns
            .iter()
            .any(|pattern| words.contains(&pattern.to_ascii_lowercase().as_str()))
}

fn extract_host_from_target(lower: &str) -> &str {
    let after_scheme = lower.split_once("://").map_or(lower, |(_, rest)| rest);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if host_port.matches(':').count() == 1 {
        host_port.split(':').next().unwrap_or(host_port)
    } else {
        host_port
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_evidence_uses_the_original_input_and_the_first_matching_segment() {
        let controls = EgressControls::try_new().unwrap();
        let input = r#"printf SampleData | "C:\Windows\System32\CLIP.EXE"; pbcopy"#;
        let signal = controls
            .clipboard_write_signal(input, |bytes| {
                assert_eq!(bytes, input.as_bytes());
                let mut digest = [0; 32];
                digest[..8].copy_from_slice(&0x0011223344556677_u64.to_be_bytes());
                digest
            })
            .unwrap();

        assert_eq!(signal.rule_id, "windows_clip");
        assert_eq!(signal.binary, "clip.exe");
        assert_eq!(signal.target, "clipboard-write:clip.exe#0011223344556677");
    }

    #[test]
    fn clipboard_reads_do_not_generate_evidence() {
        let controls = EgressControls::try_new().unwrap();
        for input in [
            "",
            "pbpaste; wl-paste; Get-Clipboard",
            "xclip -selection clipboard -o",
            "XCLIP -SEL clipboard -OUT",
            "xclip",
            "pbcopy-backup",
        ] {
            assert!(
                controls
                    .clipboard_write_signal(input, |_| panic!("unexpected digest for {input:?}"))
                    .is_none()
            );
        }

        let signal = controls
            .clipboard_write_signal("xclip -o; /usr/bin/xclip -in", |_| [0; 32])
            .unwrap();
        assert_eq!(signal.rule_id, "x11_xclip");
    }

    #[test]
    fn production_targets_preserve_prefixes_and_registered_matching() {
        let mut controls = EgressControls::try_new().unwrap();
        controls.add_production_target("  DB.Example.test  ");
        controls.add_production_target("  ");

        for target in [
            " ORG.PRODUCTION-42 ",
            "https://user@PROD.example.test:443/path",
            "https://replica.db.example.test:443",
            "account/DB.EXAMPLE.TEST",
        ] {
            assert!(controls.is_production_target(target), "{target}");
        }
        for target in [" ", "https://dev.example.test:443", "https://[::1]:443"] {
            assert!(!controls.is_production_target(target), "{target}");
        }
    }

    #[test]
    fn only_an_unsupported_required_snapshot_overrides_the_verdict() {
        let snapshot = [ObligationKind::Snapshot];
        let reason = "control point does not support snapshots";
        assert_eq!(
            enforce_snapshot_obligation(
                ObligationSupport::Unsupported,
                &snapshot,
                Verdict::Allow,
                reason
            ),
            Err(("policy.obligation-unmet", reason.into()))
        );
        assert_eq!(
            enforce_snapshot_obligation(
                ObligationSupport::Supported,
                &snapshot,
                Verdict::Allow,
                reason
            ),
            Ok(Verdict::Allow)
        );
        assert_eq!(
            enforce_snapshot_obligation(
                ObligationSupport::Unsupported,
                &[ObligationKind::Receipt],
                Verdict::Deny,
                reason,
            ),
            Ok(Verdict::Deny)
        );
    }

    #[test]
    fn file_target_extraction_skips_urls_synthetic_prefixes_and_duplicates() {
        let args = serde_json::json!({
            "path": "src/lib.rs",
            "url": "https://example.test/not-a-file",
            "target_path": "production-target:db",
            "files": ["src/lib.rs", "src/main.rs", "mcp://tool/write"],
            "edits": [
                {"file_path": "crates/a.rs"},
                {"destination": "  crates/b.rs  "}
            ]
        });
        assert_eq!(
            extract_file_targets_from_json(&args),
            Ok(vec![
                "src/lib.rs".to_owned(),
                "src/main.rs".to_owned(),
                "crates/a.rs".to_owned(),
                "crates/b.rs".to_owned(),
            ])
        );
        let mut deep = serde_json::json!({"path": "leaf.rs"});
        for _ in 0..10 {
            deep = serde_json::json!({"nested": deep});
        }
        assert!(extract_file_targets_from_json(&deep).is_err());

        let many: Vec<serde_json::Value> = (0..257)
            .map(|i| serde_json::Value::String(format!("f{i}.rs")))
            .collect();
        assert!(extract_file_targets_from_json(&serde_json::json!({"paths": many})).is_err());

        let mut dupes: Vec<serde_json::Value> = vec!["same.rs".into(); 300];
        dupes.push("other.rs".into());
        assert_eq!(
            extract_file_targets_from_json(&serde_json::json!({"paths": dupes})),
            Ok(vec!["same.rs".to_owned(), "other.rs".to_owned()])
        );
        assert!(is_synthetic_or_url_target("mcp://server/tool"));
        assert!(is_synthetic_or_url_target("production-target:foo"));
        assert!(is_synthetic_or_url_target("  "));
        assert!(!is_synthetic_or_url_target("src/lib.rs"));
    }

    #[test]
    fn file_target_extraction_includes_target_key_and_rejects_file_uris() {
        let with_target = serde_json::json!({
            "path": "src/ok.rs",
            "target": "src/secret.rs",
        });
        assert_eq!(
            extract_file_targets_from_json(&with_target),
            Ok(vec!["src/ok.rs".to_owned(), "src/secret.rs".to_owned()])
        );
        let with_file_uri = serde_json::json!({
            "paths": ["src/ok.rs", "file:///workspace/secret.txt"],
        });
        assert!(extract_file_targets_from_json(&with_file_uri).is_err());
        let with_upper_file_uri = serde_json::json!({
            "target": "FILE://localhost/etc/passwd",
        });
        assert!(extract_file_targets_from_json(&with_upper_file_uri).is_err());
    }
}
