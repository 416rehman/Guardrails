// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Structural risk-tagging and clause evaluation helpers for `crates::analyze` (`D-10`, `D-28`).

use std::collections::BTreeMap;

use grdr_model::{ActionClass, CommandParseStatus, SecondaryAction};

use crate::analyze::arg_roles::default_argument_role_catalog;
use crate::analyze::cmd::{CommandTree, canonicalise_shell_plausible_with_partial};
use crate::analyze::cmd_wrappers::unwrap_prefix_command;
use crate::analyze::content::try_scan_deterministic_content;
use crate::analyze::effects::{is_network_effect, is_recursive_effect};
use crate::analyze::net::{
    HostClass, HostClassifierConfig, HostSyntax, IpExposureClass, NormalizedHostUrl,
    UserinfoPresence, classify_url_or_host,
};
use crate::analyze::pack_lists::{SignalPatternCatalog, default_signal_pattern_catalog};
use crate::analyze::path::{
    ProtectedPathClass, canonicalize_path_lex, canonicalize_windows_path_lex, split_ntfs_ads,
};
use crate::analyze::path_rules::try_classify_protected_path;
use crate::analyze::risk_destructive::{is_destructive_clause, split_unrooted_cmd_switches};
use crate::analyze::types::{Resolution, ShellLimits};

pub(crate) fn evaluate_exec_target(
    target: &str,
    legacy_cmd_status: CommandParseStatus,
    legacy_canonical_text: String,
) -> (String, CommandParseStatus, Option<CommandTree>) {
    let limits = ShellLimits::from_schema();
    let (shell_res, partial_tree) =
        canonicalise_shell_plausible_with_partial(target.as_bytes(), &BTreeMap::new(), &limits);
    let (shell_status, tree_opt) = match shell_res {
        Resolution::Resolved(tree) => (CommandParseStatus::Resolved, Some(tree)),
        Resolution::Unresolved(_) => (CommandParseStatus::Unresolved, partial_tree),
        Resolution::Malformed(_) => (CommandParseStatus::Malformed, partial_tree),
    };
    let status = worse_parse_status(legacy_cmd_status, shell_status);
    let canonical = match &tree_opt {
        Some(tree)
            if shell_status == CommandParseStatus::Resolved && !tree.canonical_lines.is_empty() =>
        {
            tree.canonical_lines.join(" ; ").to_ascii_lowercase()
        }
        _ => legacy_canonical_text,
    };
    (canonical, status, tree_opt)
}

pub(crate) fn apply_tree_risk(
    tree: &CommandTree,
    corpus: &mut String,
    case_corpus: &mut String,
    risk_tags: &mut Vec<String>,
    risk_score: &mut u32,
) {
    if tree.decoded_layers > 0 {
        add_risk(risk_tags, risk_score, "exec.decoded", 30);
    }
    for line in &tree.canonical_lines {
        corpus.push('\n');
        corpus.push_str(&line.to_ascii_lowercase());
        case_corpus.push('\n');
        case_corpus.push_str(line);
    }
    for child in &tree.decoded_children {
        corpus.push('\n');
        corpus.push_str(&child.to_ascii_lowercase());
        case_corpus.push('\n');
        case_corpus.push_str(child);
    }
    for fact in &tree.facts {
        push_unique_tag(risk_tags, &fact.key);
    }
    for clause in &tree.clauses {
        for tok in &clause.argv {
            let tok_bin = tok
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(tok)
                .to_ascii_lowercase();
            if matches!(
                tok_bin.as_str(),
                "sudo" | "doas" | "runas" | "pkexec" | "su"
            ) {
                add_risk(risk_tags, risk_score, "privilege-escalation", 50);
            }
        }
        let effective = unwrap_prefix_command(&clause.argv);
        let Some(cmd0) = effective.first().or_else(|| clause.argv.first()) else {
            continue;
        };
        let (bin, inline_switches) = if let Some((head, sw)) = split_unrooted_cmd_switches(cmd0) {
            (head.to_ascii_lowercase(), Some(sw))
        } else {
            (
                cmd0.rsplit(['/', '\\'])
                    .next()
                    .unwrap_or(cmd0)
                    .to_ascii_lowercase(),
                None,
            )
        };
        if matches!(bin.as_str(), "sudo" | "doas" | "runas" | "pkexec" | "su") {
            add_risk(risk_tags, risk_score, "privilege-escalation", 50);
        }
        if is_network_bin(&bin) {
            add_risk(risk_tags, risk_score, "external-network", 30);
        }
        if is_destructive_clause(&bin, effective, inline_switches) {
            add_risk(risk_tags, risk_score, "destructive-action", 45);
        }
        for arg in &clause.argv {
            if let Some(url_cand) = extract_exec_url_candidate(arg, &bin)
                && let Resolution::Resolved(url_norm) =
                    classify_url_or_host(url_cand, &HostClassifierConfig::default())
            {
                apply_net_risk(&url_norm, risk_tags, risk_score);
            }
            let canon = canonicalize_path_lex(arg);
            let clean_path = strip_exec_path_ads_and_win_dots(arg, &canon);
            apply_path_class_risk(&clean_path, risk_tags, risk_score);
        }
    }
}

/// Risk tags implied by what a command will do, whichever program does it.
pub(crate) fn apply_effect_risk(
    actions: &[SecondaryAction],
    risk_tags: &mut Vec<String>,
    risk_score: &mut u32,
) {
    for action in actions {
        if is_network_effect(action) {
            add_risk(risk_tags, risk_score, "external-network", 30);
            if let Resolution::Resolved(url_norm) =
                classify_url_or_host(&action.target, &HostClassifierConfig::default())
            {
                apply_net_risk(&url_norm, risk_tags, risk_score);
            }
        }
        if is_recursive_effect(action) {
            add_risk(risk_tags, risk_score, "destructive-action", 45);
        }
    }
}

pub(crate) fn is_posix_only_path(raw: &str, canon: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.contains('\\')
        && !is_win_drive_prefix(trimmed)
        && !is_win_drive_prefix(canon)
        && !canon.starts_with("//")
        && (canon.starts_with('/') || canon.starts_with("~/"))
}

pub(crate) fn strip_exec_path_ads_and_win_dots(raw: &str, canon: &str) -> String {
    if is_posix_only_path(raw, canon) {
        return canon.to_owned();
    }
    let (base, _ads) = split_ntfs_ads(canon);
    canonicalize_windows_path_lex(base)
}

fn is_win_drive_prefix(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some(d), Some(':')) if d.is_ascii_alphabetic()
    )
}

fn is_network_bin(bin: &str) -> bool {
    default_argument_role_catalog().is_ok_and(|catalog| catalog.is_network_program(bin))
}

fn extract_exec_url_candidate<'a>(arg: &'a str, bin: &str) -> Option<&'a str> {
    let trimmed = arg.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lowered_head = trimmed.get(..6).map(str::to_ascii_lowercase);
    let url_flag_rhs = if lowered_head.as_deref() == Some("--url=") {
        trimmed.get(6..).map(str::trim)
    } else {
        None
    };
    let effective = url_flag_rhs.unwrap_or(trimmed);
    if effective.contains("://") {
        let cand = if url_flag_rhs.is_none() && effective.starts_with('-') {
            effective.split_once('=').map(|(_, rhs)| rhs)?
        } else {
            effective
        };
        let low = cand.to_ascii_lowercase();
        if cand.contains("://") && !low.starts_with("file://") {
            return Some(cand);
        }
        return None;
    }
    if is_network_bin(bin)
        && !effective.starts_with(['-', '/', '.', '\\'])
        && is_bare_host_or_ipv4(effective)
    {
        return Some(effective);
    }
    None
}

pub(crate) fn is_bare_host_or_ipv4(text: &str) -> bool {
    if text.starts_with(['/', '.', '~', '$', '@', '+']) {
        return false;
    }
    let before_path = text.split(['/', '?', '#']).next().unwrap_or(text);
    if before_path.is_empty() || before_path.contains(['\\', '=']) {
        return false;
    }
    let host_port = before_path.rsplit('@').next().unwrap_or(before_path);
    let authority = if host_port.starts_with('[') {
        host_port
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or(host_port)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    if authority.is_empty() {
        return false;
    }
    before_path.contains(['.', ':'])
        || crate::analyze::net_ip::parse_non_canonical_ipv4(authority)
            .is_some_and(|ip| u32::from(ip) >= u32::from_be_bytes([1, 0, 0, 0]))
}

pub(crate) fn apply_path_class_risk(path: &str, risk_tags: &mut Vec<String>, risk_score: &mut u32) {
    let Ok(classes) = try_classify_protected_path(path) else {
        add_risk(risk_tags, risk_score, "agent-control-file", 90);
        add_risk(risk_tags, risk_score, "catalog.unavailable", 90);
        return;
    };
    for cls in classes {
        match cls {
            ProtectedPathClass::AgentControl
            | ProtectedPathClass::GrdrControl
            | ProtectedPathClass::MonitoringConfig => {
                add_risk(risk_tags, risk_score, "agent-control-file", 70);
            }
            ProtectedPathClass::CredStore
            | ProtectedPathClass::PrivateKey
            | ProtectedPathClass::AgentStore
            | ProtectedPathClass::BrowserStore
            | ProtectedPathClass::Autorun => {
                add_risk(risk_tags, risk_score, "sensitive-credential", 65);
            }
            ProtectedPathClass::SessionTmp => {}
        }
    }
}

pub(crate) fn apply_net_risk(
    url_norm: &NormalizedHostUrl,
    risk_tags: &mut Vec<String>,
    risk_score: &mut u32,
) {
    if url_norm.host_syntax == HostSyntax::RawIpLiteral {
        add_risk(risk_tags, risk_score, "host.raw-ip", 35);
    }
    if url_norm.userinfo == UserinfoPresence::Present {
        add_risk(risk_tags, risk_score, "url.userinfo", 45);
    }
    match url_norm.ip_exposure {
        Some(IpExposureClass::Loopback) => add_risk(risk_tags, risk_score, "ip.loopback", 30),
        Some(IpExposureClass::CloudMetadataLinkLocal) => {
            add_risk(risk_tags, risk_score, "ip.cloud-metadata", 65);
        }
        Some(IpExposureClass::PrivateRfc1918) => {
            add_risk(risk_tags, risk_score, "ip.private-rfc1918", 40);
        }
        Some(IpExposureClass::PublicRoutable) => {
            add_risk(risk_tags, risk_score, "ip.public-routable", 10);
        }
        None => {}
    }
    for cls in &url_norm.classes {
        match cls {
            HostClass::CloudMetadata => {
                add_risk(risk_tags, risk_score, "host.cloud-metadata", 65);
            }
            HostClass::PasteCapture => add_risk(risk_tags, risk_score, "host.paste-capture", 50),
            HostClass::TunnelService => {
                add_risk(risk_tags, risk_score, "host.tunnel-service", 50);
            }
            HostClass::Signup => add_risk(risk_tags, risk_score, "host.signup", 35),
            HostClass::OrgInternal => add_risk(risk_tags, risk_score, "host.org-internal", 25),
            HostClass::MultiTenantApi => {
                add_risk(risk_tags, risk_score, "host.multi-tenant-api", 25);
            }
            HostClass::ModelProvider | HostClass::PackageRegistry => {}
        }
    }
    for fact in &url_norm.facts {
        push_unique_tag(risk_tags, &fact.key);
    }
}

pub(crate) fn apply_content_risk(
    target: &str,
    case_corpus: &str,
    command_status: &mut CommandParseStatus,
    risk_tags: &mut Vec<String>,
    risk_score: &mut u32,
) {
    match (
        try_scan_deterministic_content(target.as_bytes()),
        try_scan_deterministic_content(case_corpus.as_bytes()),
    ) {
        (Ok(raw_content), Ok(decoded_content)) => {
            if !raw_content.matches.is_empty() || !decoded_content.matches.is_empty() {
                add_risk(risk_tags, risk_score, "content.secret", 60);
            }
            for tag in ["content.truncated", "content.decode_truncated"] {
                if raw_content.facts.iter().any(|f| f.key == tag)
                    || decoded_content.facts.iter().any(|f| f.key == tag)
                {
                    add_risk(risk_tags, risk_score, tag, 25);
                }
            }
        }
        _ => {
            *command_status = CommandParseStatus::Malformed;
            add_risk(risk_tags, risk_score, "catalog.unavailable", 90);
        }
    }
}

pub(crate) fn apply_pattern_risk(
    raw_target: &str,
    raw_lower: &str,
    corpus: &str,
    action_class: ActionClass,
    risk_tags: &mut Vec<String>,
    risk_score: &mut u32,
) {
    let Ok(signals) = default_signal_pattern_catalog() else {
        add_risk(risk_tags, risk_score, "catalog.unavailable", 90);
        return;
    };
    apply_pattern_risk_with_catalog(
        raw_target,
        raw_lower,
        corpus,
        action_class,
        signals,
        risk_tags,
        risk_score,
    );
}

pub(crate) fn apply_pattern_risk_with_catalog(
    raw_target: &str,
    raw_lower: &str,
    corpus: &str,
    action_class: ActionClass,
    signals: &SignalPatternCatalog,
    risk_tags: &mut Vec<String>,
    risk_score: &mut u32,
) {
    use grdr_fastpath::{
        contains_norm_icase_lowered as text, contains_path_pattern_lowered as path,
        contains_segment_icase_lowered as seg,
    };
    let h = |needles, f| matches_either(raw_lower, corpus, needles, f);
    if h(&signals.agent_control_risk_patterns, seg) {
        add_risk(risk_tags, risk_score, "agent-control-file", 70);
    }
    if h(&signals.credential_risk_patterns, path) {
        add_risk(risk_tags, risk_score, "sensitive-credential", 65);
    }
    if h(&signals.hook_bypass_risk_patterns, text) {
        add_risk(risk_tags, risk_score, "hook-bypass", 75);
    }
    if h(&signals.destructive_risk_patterns, text) || action_class == ActionClass::FileDelete {
        add_risk(risk_tags, risk_score, "destructive-action", 45);
    }
    if h(&signals.privilege_escalation_patterns, text) || action_class == ActionClass::Elevate {
        add_risk(risk_tags, risk_score, "privilege-escalation", 50);
    }
    if h(&signals.external_network_risk_patterns, text)
        || matches!(
            action_class,
            ActionClass::NetRequest | ActionClass::NetConnect | ActionClass::DataFlow
        )
    {
        add_risk(risk_tags, risk_score, "external-network", 30);
    }
    if matches!(action_class, ActionClass::McpCall | ActionClass::McpConnect)
        && crate::policy::signals_scan::mcp_tool_tokens(raw_target)
            .iter()
            .any(|t| signals.mcp_write_tokens.iter().any(|w| w == t))
    {
        add_risk(risk_tags, risk_score, "mcp-write", 35);
    }
}

pub(crate) fn add_risk(risk_tags: &mut Vec<String>, risk_score: &mut u32, tag: &str, pts: u32) {
    if push_unique_tag(risk_tags, tag) {
        *risk_score = risk_score.saturating_add(pts);
    }
}

fn push_unique_tag(risk_tags: &mut Vec<String>, tag: &str) -> bool {
    if risk_tags.iter().any(|t| t == tag) {
        false
    } else {
        risk_tags.push(tag.to_owned());
        true
    }
}

pub(crate) fn worse_parse_status(
    a: CommandParseStatus,
    b: CommandParseStatus,
) -> CommandParseStatus {
    match (a, b) {
        (CommandParseStatus::Malformed, _) | (_, CommandParseStatus::Malformed) => {
            CommandParseStatus::Malformed
        }
        (CommandParseStatus::Unresolved, _) | (_, CommandParseStatus::Unresolved) => {
            CommandParseStatus::Unresolved
        }
        _ => CommandParseStatus::Resolved,
    }
}

fn matches_either(
    raw: &str,
    normalized: &str,
    needles: &[String],
    matcher: fn(&str, &str) -> bool,
) -> bool {
    needles
        .iter()
        .any(|needle| matcher(raw, needle.as_str()) || matcher(normalized, needle.as_str()))
}

#[cfg(test)]
mod tests {
    use crate::analyze::classify_target;
    use grdr_model::ActionClass;

    #[test]
    fn multi_tenant_saas_endpoints_emit_risk_tag_and_score() {
        for url in [
            "https://api.github.com/repos/org/repo",
            "https://s3.amazonaws.com/bucket/key",
            "https://storage.googleapis.com/bucket/object",
            "https://graph.microsoft.com/v1.0/me",
            "https://slack.com/api/chat.postMessage",
        ] {
            let res = classify_target(ActionClass::NetRequest, url);
            assert!(
                res.risk_tags.iter().any(|t| t == "host.multi-tenant-api"),
                "expected host.multi-tenant-api tag for {url}, got {:?}",
                res.risk_tags
            );
            assert!(
                res.risk_score >= 25,
                "expected elevated risk_score for {url}"
            );
        }

        let plain = classify_target(ActionClass::NetRequest, "https://example.org/docs");
        assert!(
            !plain.risk_tags.iter().any(|t| t == "host.multi-tenant-api"),
            "unexpected multi-tenant-api tag for plain domain: {:?}",
            plain.risk_tags
        );
    }

    #[test]
    fn camel_case_mcp_write_tools_keep_mcp_write_risk_tag() {
        for target in ["github/createIssue", "fs/deleteFile", "slack/sendMessage"] {
            let res = classify_target(ActionClass::McpCall, target);
            assert!(
                res.risk_tags.iter().any(|t| t == "mcp-write"),
                "expected mcp-write tag for {target}, got {:?}",
                res.risk_tags
            );
        }
        let read_only = classify_target(ActionClass::McpCall, "github/readFile");
        assert!(
            !read_only.risk_tags.iter().any(|t| t == "mcp-write"),
            "unexpected mcp-write tag for read tool: {:?}",
            read_only.risk_tags
        );
    }
}
