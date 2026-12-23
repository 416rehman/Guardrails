// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use grdr_agents::{
    AgentCatalogue, AgentManifest, ManagedHookOs, ManagedInstallOutcome, ManagedTrustMode,
    VendorFailClosedGate, compile_managed_hook_policy, reconcile_managed_hook_with_trust,
    render_managed_hook,
};
use grdr_peer_os::fs_open::verify_executable_path;
use serde::{Deserialize, Serialize};

use crate::hook::{CLI_DEFAULT_HOOK_COMMAND, installed_executable};
use crate::hook_machine_env::{
    DeviceManagementOwnership, DirPrepareError, ManagedDirKind, admin_path_for_os, is_elevated,
    load_active_machine_policy, packaged_data_and_journal_dirs, prepare_directory,
    probe_device_management, resolve_managed_path,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MachineAgentStatus {
    Preview,
    Installed,
    Reconciled,
    Unchanged,
    MdmManaged,
    AwaitingOwner,
    ExternalOwner,
    UntrustedPath,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MachineAgentReport {
    pub(crate) agent: String,
    pub(crate) path: Option<String>,
    pub(crate) status: MachineAgentStatus,
    pub(crate) detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MachineReconcileSummary {
    pub(crate) agents: Vec<MachineAgentReport>,
}

struct MachineInstallContext {
    os: ManagedHookOs,
    trust: ManagedTrustMode,
    data_dir: PathBuf,
    fallback_data_dir: Option<PathBuf>,
    journal_dir: PathBuf,
    scoped_root: Option<PathBuf>,
    elevated: bool,
    executable: PathBuf,
    verify_exe_trust: bool,
    mdm_override: Option<DeviceManagementOwnership>,
}

pub(crate) fn run_machine_install(agent: &str, command: &str, apply: bool, json: bool) -> ExitCode {
    let ctx = match production_context() {
        Ok(ctx) => ctx,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    match execute_machine_install(&ctx, agent, command, apply, !json) {
        Ok(summary) => {
            if json {
                match serde_json::to_string(&summary) {
                    Ok(out) => println!("{out}"),
                    Err(error) => {
                        eprintln!(
                            "GRDR-CLI-0004: failed serializing machine install summary: {error}"
                        );
                        return ExitCode::FAILURE;
                    }
                }
            }
            if summary_has_fatal_error(&summary, agent == "all") {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn production_context() -> Result<MachineInstallContext, String> {
    let executable = installed_executable()?;
    let (data_dir, fallback_data_dir, journal_dir) = packaged_data_and_journal_dirs()?;
    Ok(MachineInstallContext {
        os: ManagedHookOs::native(),
        trust: ManagedTrustMode::Protected,
        data_dir,
        fallback_data_dir,
        journal_dir,
        scoped_root: None,
        elevated: is_elevated(),
        executable,
        verify_exe_trust: true,
        mdm_override: None,
    })
}

fn execute_machine_install(
    ctx: &MachineInstallContext,
    agent: &str,
    command: &str,
    apply: bool,
    emit_human: bool,
) -> Result<MachineReconcileSummary, String> {
    if !ctx.elevated {
        return Err(
            "GRDR-CLI-0005: machine hook installation requires administrator access.".into(),
        );
    }
    if command != CLI_DEFAULT_HOOK_COMMAND && Path::new(command) != ctx.executable {
        return Err("GRDR-CLI-0001: --command must name the installed grdr-hook executable".into());
    }
    if ctx.verify_exe_trust {
        let protected = matches!(ctx.trust, ManagedTrustMode::Protected);
        verify_executable_path(&ctx.executable, protected).map_err(|err| err.to_string())?;
    }
    let executable = ctx
        .executable
        .to_str()
        .ok_or("GRDR-CLI-0001: invalid hook executable path")?;
    let catalogue = AgentCatalogue::embedded().map_err(|err| err.to_string())?;
    let manifests = select_manifests(&catalogue, agent, ctx.os)?;
    let protected = matches!(ctx.trust, ManagedTrustMode::Protected);
    let (packs, kill_switch) =
        load_active_machine_policy(&ctx.data_dir, ctx.fallback_data_dir.as_deref(), protected)?;
    let rules =
        compile_managed_hook_policy(&packs, &kill_switch).map_err(|error| error.to_string())?;

    let mut reports = Vec::with_capacity(manifests.len());
    for manifest in manifests {
        let report = process_agent(ctx, manifest, executable, &packs, &rules, apply, emit_human);
        reports.push(report);
    }
    Ok(MachineReconcileSummary { agents: reports })
}

fn select_manifests<'a>(
    catalogue: &'a AgentCatalogue,
    agent: &str,
    os: ManagedHookOs,
) -> Result<Vec<&'a AgentManifest>, String> {
    if agent == "all" {
        return Ok(catalogue
            .agents()
            .iter()
            .filter(|manifest| {
                manifest.hook.managed_format.is_some() && admin_path_for_os(manifest, os).is_some()
            })
            .collect());
    }
    let manifest = catalogue
        .resolve(agent)
        .ok_or("GRDR-CLI-0001: unknown agent")?;
    Ok(vec![manifest])
}

fn process_agent(
    ctx: &MachineInstallContext,
    manifest: &AgentManifest,
    executable: &str,
    packs: &[grdr_model::PolicyPack],
    rules: &[grdr_core::policy::CompiledRuleMeta],
    apply: bool,
    emit_human: bool,
) -> MachineAgentReport {
    let document = match render_managed_hook(
        manifest,
        executable,
        ctx.os,
        packs,
        rules,
        VendorFailClosedGate::DefaultOpen,
    ) {
        Ok(doc) => doc,
        Err(error) => {
            return failed_report(&manifest.id, None, error.to_string(), emit_human);
        }
    };
    let path = match resolve_managed_path(
        &document.catalogued_path,
        ctx.os,
        ctx.scoped_root.as_deref(),
    ) {
        Ok(path) => path,
        Err(error) => return failed_report(&manifest.id, None, error, emit_human),
    };
    let path_str = Some(path.display().to_string());

    if !apply {
        if emit_human {
            println!(
                "Preview for {}. Pass --apply to install.\n{}",
                path.display(),
                document.contents
            );
        }
        return MachineAgentReport {
            agent: manifest.id.clone(),
            path: path_str,
            status: MachineAgentStatus::Preview,
            detail: None,
        };
    }

    let mdm = match ctx.mdm_override {
        Some(override_state) => Ok(override_state),
        None => probe_device_management(manifest, executable),
    };
    match mdm {
        #[cfg(any(windows, target_os = "macos"))]
        Ok(DeviceManagementOwnership::ManagedWithHook) => {
            if emit_human {
                println!(
                    "Managed settings for {} are enforced by device management.",
                    manifest.id
                );
            }
            return MachineAgentReport {
                agent: manifest.id.clone(),
                path: path_str,
                status: MachineAgentStatus::MdmManaged,
                detail: None,
            };
        }
        #[cfg(any(windows, target_os = "macos", test))]
        Ok(DeviceManagementOwnership::AwaitingOwner) => {
            let detail = format!(
                "managed settings for {} are shadowed by device management without {} hooks (awaiting-owner)",
                manifest.id,
                crate::brand::brand_short_name()
            );
            if emit_human {
                eprintln!("GRDR-CLI-0005: {detail}");
            }
            return MachineAgentReport {
                agent: manifest.id.clone(),
                path: path_str,
                status: MachineAgentStatus::AwaitingOwner,
                detail: Some(detail),
            };
        }
        Ok(DeviceManagementOwnership::NotManaged) => {}
        Err(error) => return failed_report(&manifest.id, path_str, error, emit_human),
    }

    let protected = matches!(ctx.trust, ManagedTrustMode::Protected);
    if let Err(err) = prepare_directory(
        &ctx.journal_dir,
        ManagedDirKind::PrivateState,
        protected,
        ctx.scoped_root.as_deref(),
    ) {
        return dir_error_report(&manifest.id, path_str, err, emit_human);
    }
    let Some(parent) = path.parent() else {
        return failed_report(
            &manifest.id,
            path_str,
            "GRDR-CLI-0001: missing managed settings directory".to_owned(),
            emit_human,
        );
    };
    if let Err(err) = prepare_directory(
        parent,
        ManagedDirKind::SharedManagedConfig,
        protected,
        ctx.scoped_root.as_deref(),
    ) {
        return dir_error_report(&manifest.id, path_str, err, emit_human);
    }

    match reconcile_managed_hook_with_trust(
        &path,
        &ctx.journal_dir,
        &document.contents,
        ctx.trust,
        &grdr_peer_os::OsLocalFs,
    ) {
        Ok(ManagedInstallOutcome::ExternalOwner) => {
            let detail = format!(
                "managed settings already have an external owner; deploy {} through that owner",
                crate::brand::brand_short_name()
            );
            if emit_human {
                eprintln!("GRDR-CLI-0005: {}: {detail}", manifest.id);
            }
            MachineAgentReport {
                agent: manifest.id.clone(),
                path: path_str,
                status: MachineAgentStatus::ExternalOwner,
                detail: Some(detail),
            }
        }
        Ok(outcome) => {
            let status = match outcome {
                ManagedInstallOutcome::Installed => MachineAgentStatus::Installed,
                ManagedInstallOutcome::Reconciled => MachineAgentStatus::Reconciled,
                ManagedInstallOutcome::Unchanged => MachineAgentStatus::Unchanged,
                ManagedInstallOutcome::ExternalOwner => MachineAgentStatus::ExternalOwner,
            };
            if emit_human {
                println!("Managed hook configured in {}.", path.display());
            }
            MachineAgentReport {
                agent: manifest.id.clone(),
                path: path_str,
                status,
                detail: None,
            }
        }
        Err(error) => failed_report(&manifest.id, path_str, error, emit_human),
    }
}

fn dir_error_report(
    agent_id: &str,
    path: Option<String>,
    err: DirPrepareError,
    emit_human: bool,
) -> MachineAgentReport {
    match err {
        DirPrepareError::UntrustedAncestor {
            path: bad_path,
            detail,
        } => {
            let msg = format!(
                "untrusted managed settings ancestor {}: {detail}",
                bad_path.display()
            );
            if emit_human {
                eprintln!("GRDR-CLI-0005: {agent_id}: {msg}");
            }
            MachineAgentReport {
                agent: agent_id.to_owned(),
                path: Some(bad_path.display().to_string()),
                status: MachineAgentStatus::UntrustedPath,
                detail: Some(msg),
            }
        }
        DirPrepareError::Failed(msg) => failed_report(agent_id, path, msg, emit_human),
    }
}

fn failed_report(
    agent_id: &str,
    path: Option<String>,
    error: String,
    emit_human: bool,
) -> MachineAgentReport {
    if emit_human {
        eprintln!("{agent_id}: {error}");
    }
    MachineAgentReport {
        agent: agent_id.to_owned(),
        path,
        status: MachineAgentStatus::Failed,
        detail: Some(error),
    }
}

fn summary_has_fatal_error(summary: &MachineReconcileSummary, all_mode: bool) -> bool {
    summary.agents.iter().any(|report| match report.status {
        MachineAgentStatus::Failed | MachineAgentStatus::UntrustedPath => true,
        MachineAgentStatus::ExternalOwner => !all_mode,
        MachineAgentStatus::Preview
        | MachineAgentStatus::Installed
        | MachineAgentStatus::Reconciled
        | MachineAgentStatus::Unchanged
        | MachineAgentStatus::MdmManaged
        | MachineAgentStatus::AwaitingOwner => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_agents::{MdmTemplateFormat, render_mdm_hook};
    use grdr_model::{
        ActionClass, ApprovalGrade, KillSwitchState, Mode, PolicyPack, PolicyRule, RuleMatch,
    };
    use grdr_store_local::{PersistedDaemonSnapshot, SNAPSHOT_SCHEMA_VERSION};

    fn trusted_test_root(tag: &str) -> PathBuf {
        let base = if cfg!(windows) {
            ["LOCALAPPDATA", "USERPROFILE"]
                .into_iter()
                .filter_map(std::env::var_os)
                .map(PathBuf::from)
                .find(|candidate| {
                    candidate.is_absolute()
                        && grdr_peer_os::fs_open::check_no_ancestor_symlinks(candidate).is_ok()
                        && grdr_peer_os::fs_open::open_nofollow_dir(candidate)
                            .and_then(|dir| {
                                grdr_peer_os::fs_open::verify_open_dir_trust(&dir, candidate, false)
                            })
                            .is_ok()
                })
                .unwrap_or_else(std::env::temp_dir)
        } else {
            let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("target");
            std::fs::canonicalize(&dir).unwrap_or(dir)
        };
        let root = base.join(format!("grdr-mach-{tag}-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        root
    }

    fn test_executable_path(os: ManagedHookOs) -> PathBuf {
        match os {
            ManagedHookOs::Windows => {
                PathBuf::from(r"C:\Program Files\Guardrails ADR\bin\grdr-hook.exe")
            }
            ManagedHookOs::Linux | ManagedHookOs::Macos => {
                PathBuf::from("/usr/local/bin/grdr-hook")
            }
        }
    }

    fn make_context(root: &Path, os: ManagedHookOs) -> MachineInstallContext {
        let data_dir = root.join("data");
        let journal_dir = data_dir.join("state").join("managed-hooks");
        MachineInstallContext {
            os,
            trust: ManagedTrustMode::CurrentUserForTest,
            data_dir,
            fallback_data_dir: None,
            journal_dir,
            scoped_root: Some(root.to_path_buf()),
            elevated: true,
            executable: test_executable_path(os),
            verify_exe_trust: false,
            mdm_override: Some(DeviceManagementOwnership::NotManaged),
        }
    }

    fn custom_locked_org_pack() -> PolicyPack {
        PolicyPack {
            id: "org-locked-test".into(),
            name: "Org Locked Test".into(),
            description: "Custom locked org pack for AC 4 verification".into(),
            version: "1.0.0".into(),
            channel: "org".into(),
            rules: vec![PolicyRule {
                id: "org-deny-vault".into(),
                title: "Block corporate vault reads".into(),
                description: "Blocks reading corporate vault paths".into(),
                mode: Mode::Block,
                min_grade: ApprovalGrade::G3,
                enabled: true,
                locked: true,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::FileRead],
                    target_prefixes: vec!["/etc/corp-vault/".into()],
                    target_contains: vec![],
                    agents: vec![],
                },
                hits: 0,
                would_ask_hits: 0,
                would_block_hits: 0,
                reason_template: "Blocked by org vault policy".into(),
                cedar: None,
            }],
            declared_reads: Default::default(),
            key_id: None,
            signature: None,
        }
    }

    #[test]
    fn machine_install_writes_all_catalogued_agents_and_repairs_drift() {
        let os = ManagedHookOs::native();
        let root = trusted_test_root("ac1-ac5");
        let ctx = make_context(&root, os);

        let first = execute_machine_install(&ctx, "all", CLI_DEFAULT_HOOK_COMMAND, true, false)
            .expect("install all managed agents");
        assert!(
            first.agents.len() >= 5,
            "expected all managed agents to be configured, got {}",
            first.agents.len()
        );
        for report in &first.agents {
            assert_eq!(
                report.status,
                MachineAgentStatus::Installed,
                "agent {} failed: {:?}",
                report.agent,
                report.detail
            );
            let target = PathBuf::from(report.path.as_deref().unwrap());
            assert!(
                target.is_file(),
                "missing managed file {}",
                target.display()
            );
            let raw = std::fs::read_to_string(&target).unwrap();
            if report.agent == "claude-code" {
                let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
                assert_eq!(parsed["allowManagedHooksOnly"], true);
                assert_eq!(
                    parsed["permissions"]["disableBypassPermissionsMode"],
                    "disable"
                );
                let hook = &parsed["hooks"]["PreToolUse"][0]["hooks"][0];
                assert!(
                    hook.get("onFailure").is_none(),
                    "onFailure must be omitted by default under D-14/R5"
                );
                assert_eq!(
                    hook["command"].as_str().unwrap().starts_with('"'),
                    os == ManagedHookOs::Windows,
                    "only a Windows executable path needs quoting"
                );
            }
            if report.agent == "codex" {
                assert!(raw.contains("allow_managed_hooks_only = true"));
                assert!(raw.contains("timeout = 1"));
            }
        }

        let claude_report = first
            .agents
            .iter()
            .find(|r| r.agent == "claude-code")
            .unwrap();
        let claude_path = PathBuf::from(claude_report.path.as_deref().unwrap());
        let expected_bytes = std::fs::read_to_string(&claude_path).unwrap();
        std::fs::write(&claude_path, "{\"tampered\":true}\n").unwrap();

        let repaired = execute_machine_install(&ctx, "all", CLI_DEFAULT_HOOK_COMMAND, true, false)
            .expect("reconcile drifted files");
        let claude_repaired = repaired
            .agents
            .iter()
            .find(|r| r.agent == "claude-code")
            .unwrap();
        assert_eq!(claude_repaired.status, MachineAgentStatus::Reconciled);
        assert_eq!(
            std::fs::read_to_string(&claude_path).unwrap(),
            expected_bytes
        );

        let steady = execute_machine_install(&ctx, "all", CLI_DEFAULT_HOOK_COMMAND, true, false)
            .expect("steady-state reconcile");
        assert!(
            steady
                .agents
                .iter()
                .all(|r| r.status == MachineAgentStatus::Unchanged)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn machine_install_loads_active_daemon_policy_packs_matching_mdm_output() {
        let os = ManagedHookOs::native();
        let root = trusted_test_root("ac4-packs");
        let ctx = make_context(&root, os);
        let store_dir = ctx.data_dir.join("snapshot-store");
        std::fs::create_dir_all(&store_dir).unwrap();
        let custom_pack = custom_locked_org_pack();
        let snapshot = PersistedDaemonSnapshot {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            device_id: "dev-test".into(),
            hostname: "host-test".into(),
            packs: vec![custom_pack.clone()],
            grants: vec![],
            approvals: vec![],
            approval_streaks: Default::default(),
            revoked_grant_ids: vec![],
            trusted_keys: vec![],
            operator_pins: vec![],
            kill_switch: KillSwitchState::Inactive,
            attempts: vec![],
            receipts: vec![],
            pending_attempts: vec![],
            pending_receipts: vec![],
            last_checkin_server_s: None,
            session_owners: vec![],
            receipt_owners: vec![],
            last_state_reset_id: None,
            org_intel_packs: vec![],
            org_intel_watermarks: Default::default(),
        };
        let state_file = store_dir.join("state.json");
        std::fs::write(&state_file, serde_json::to_vec(&snapshot).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&ctx.data_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
            std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&state_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let summary =
            execute_machine_install(&ctx, "claude-code", CLI_DEFAULT_HOOK_COMMAND, true, false)
                .expect("install claude-code with active snapshot pack");
        assert_eq!(summary.agents[0].status, MachineAgentStatus::Installed);
        let installed_bytes =
            std::fs::read_to_string(summary.agents[0].path.as_deref().unwrap()).unwrap();

        let catalogue = AgentCatalogue::embedded().unwrap();
        let claude = catalogue.resolve("claude-code").unwrap();
        let packs = [custom_pack];
        let rules = compile_managed_hook_policy(&packs, &KillSwitchState::Inactive).unwrap();
        let mdm_bytes = render_mdm_hook(
            claude,
            ctx.executable.to_str().unwrap(),
            os,
            MdmTemplateFormat::Json,
            &packs,
            &rules,
            VendorFailClosedGate::DefaultOpen,
        )
        .unwrap();
        assert!(
            installed_bytes.contains("Read(/etc/corp-vault/*)"),
            "custom locked rule must compile into Claude Code managed settings: {installed_bytes}"
        );
        assert_eq!(
            installed_bytes, mdm_bytes,
            "local machine install and MDM output must be byte-identical for custom locked packs"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn mdm_awaiting_owner_and_external_owner_are_reported_explicitly() {
        let os = ManagedHookOs::native();
        let root = trusted_test_root("mdm-ext");
        let mut ctx = make_context(&root, os);
        ctx.mdm_override = Some(DeviceManagementOwnership::AwaitingOwner);
        let mdm_summary =
            execute_machine_install(&ctx, "claude-code", CLI_DEFAULT_HOOK_COMMAND, true, false)
                .expect("mdm awaiting-owner report");
        assert_eq!(
            mdm_summary.agents[0].status,
            MachineAgentStatus::AwaitingOwner
        );

        ctx.mdm_override = Some(DeviceManagementOwnership::NotManaged);
        let catalogue = AgentCatalogue::embedded().unwrap();
        let claude = catalogue.resolve("claude-code").unwrap();
        let claude_path = resolve_managed_path(
            admin_path_for_os(claude, os).unwrap(),
            os,
            ctx.scoped_root.as_deref(),
        )
        .unwrap();
        std::fs::create_dir_all(claude_path.parent().unwrap()).unwrap();
        std::fs::write(&claude_path, "{\"owner\":\"it-team\"}\n").unwrap();

        let all_summary =
            execute_machine_install(&ctx, "all", CLI_DEFAULT_HOOK_COMMAND, true, false)
                .expect("all mode preserves external owner without failing other agents");
        assert!(!summary_has_fatal_error(&all_summary, true));
        let claude_res = all_summary
            .agents
            .iter()
            .find(|r| r.agent == "claude-code")
            .unwrap();
        assert_eq!(claude_res.status, MachineAgentStatus::ExternalOwner);
        assert_eq!(
            std::fs::read_to_string(&claude_path).unwrap(),
            "{\"owner\":\"it-team\"}\n"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
