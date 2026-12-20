// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Compiles and signs binary `GRDRFLT1` floor tables (`floor.bin` + `floor.pub`) in the
//! protected state directory and provides deny-wins in-memory `overload` fallback evaluation.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::Path;

use grdr_crypto::{SigningKeypair, sha256_hex};
use grdr_fastpath::{FastActionClass, FastVerdict};
use grdr_model::eval::essentials_pack;
use grdr_model::{ActionClass, FloorPattern, Mode, PolicyPack};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_file, sync_parent_dir,
};
use grdr_wire::floor_bin::{
    EngineReach, FloorMatchKind, FloorRuleRecord, FloorTableDocument, encode_signed_floor_table,
    floor_verdict_rank, strictest_floor_match,
};
use grdr_wire::messages::{WireActionClass, WireControlPoint};
use thiserror::Error;

use crate::dir_guard::DirTrust;

const FLOOR_TTL_SECS: i64 = 7 * 24 * 3600;
const ALL_FAST_ACTION_CLASSES: [FastActionClass; 15] = [
    FastActionClass::Exec,
    FastActionClass::FileRead,
    FastActionClass::FileWrite,
    FastActionClass::FileDelete,
    FastActionClass::NetConnect,
    FastActionClass::NetRequest,
    FastActionClass::LlmRequest,
    FastActionClass::McpConnect,
    FastActionClass::McpCall,
    FastActionClass::CredUse,
    FastActionClass::AgentSpawn,
    FastActionClass::ConfigChange,
    FastActionClass::Elevate,
    FastActionClass::UiAct,
    FastActionClass::DataFlow,
];

/// Rule id prefix of the class rows that decide while the policy engine cannot answer.
pub(crate) const ENGINE_UNAVAILABLE_RULE_PREFIX: &str = "system.engine-unavailable.";
const ENGINE_UNAVAILABLE_REASON: &str = "GRDR-DAEM-0019: the policy engine is not answering, and \
the active policy blocks this kind of action until it does; retry shortly";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FloorCompileError {
    #[error("GRDR-DAEM-0006: failed compiling or persisting binary floor table: {0}")]
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct CompiledFloorCache {
    pub epoch: u64,
    pub digest_hex: String,
    pub doc: FloorTableDocument,
}

impl CompiledFloorCache {
    /// `engine_required` adds the engine-unavailable rows (`D-15`): a
    /// class that an enabled Block rule enforces is denied, per agent scope, while the engine
    /// cannot answer. Ask rules add none, since no approval can complete without the engine.
    /// The rows follow the current packs only and are never carried over from `prior_rules`.
    #[allow(clippy::too_many_arguments)]
    pub fn compile_and_write(
        packs: &[PolicyPack],
        prior_rules: &[FloorRuleRecord],
        forced_deny_rule_ids: &BTreeSet<String>,
        engine_required: bool,
        dir_trust: DirTrust,
        epoch: u64,
        now_unix_s: i64,
        state_dir: &Path,
        signing_key: &SigningKeypair,
    ) -> Result<Self, FloorCompileError> {
        let mut essentials = essentials_pack();
        crate::rule_ops::merge_narrowed_essentials_into_floor(packs, &mut essentials);
        let mut combined: Vec<&PolicyPack> = Vec::with_capacity(packs.len().saturating_add(1));
        // Keep built-in essentials baseline ahead of other packs while merging daemon-narrowed modes.
        combined.push(&essentials);
        for pack in packs {
            if pack.id != essentials.id {
                combined.push(pack);
            }
        }

        let mut rules = Vec::new();
        let mut engine_loss: BTreeSet<(u8, Vec<String>)> = BTreeSet::new();
        for pack in combined {
            for rule in &pack.rules {
                if !rule.enabled || matches!(rule.mode, Mode::Off | Mode::Watch) {
                    continue;
                }
                let mut verdict = match rule.mode {
                    Mode::Ask => FastVerdict::StepUp,
                    Mode::Block => FastVerdict::Deny,
                    Mode::Off | Mode::Watch => continue,
                };
                if forced_deny_rule_ids.contains(&rule.id) {
                    verdict = FastVerdict::Deny;
                }
                let classes: Vec<FastActionClass> = if rule.matcher.action_classes.is_empty() {
                    ALL_FAST_ACTION_CLASSES.to_vec()
                } else {
                    rule.matcher
                        .action_classes
                        .iter()
                        .map(|&cls| map_action_class(cls))
                        .collect()
                };
                let patterns = rule.floor_patterns();
                for fast_cls in classes {
                    if engine_required && verdict == FastVerdict::Deny {
                        let mut agents = rule.matcher.agents.clone();
                        agents.sort();
                        engine_loss.insert((fast_cls as u8, agents));
                    }
                    for pattern in &patterns {
                        let (match_kind, pattern) = match *pattern {
                            FloorPattern::Contains(text) => (FloorMatchKind::Contains, text),
                            FloorPattern::Prefix(text) => (FloorMatchKind::Prefix, text),
                            FloorPattern::Any => (FloorMatchKind::Any, ""),
                        };
                        rules.push(FloorRuleRecord {
                            action_class: fast_cls,
                            verdict,
                            match_kind,
                            rule_id: rule.id.clone(),
                            pattern: pattern.to_owned(),
                            agents: rule.matcher.agents.clone(),
                        });
                    }
                }
            }
        }

        for (class, agents) in engine_loss {
            if let Some(action_class) = FastActionClass::from_u8(class) {
                rules.push(FloorRuleRecord {
                    action_class,
                    verdict: FastVerdict::Deny,
                    match_kind: FloorMatchKind::OnEngineLoss,
                    rule_id: engine_unavailable_rule_id(action_class),
                    pattern: String::new(),
                    agents,
                });
            }
        }

        // Preserve monotonic floor non-weakening from prior compiled floor rules (`D-02`).
        for prior in prior_rules
            .iter()
            .filter(|prior| prior.match_kind != FloorMatchKind::OnEngineLoss)
        {
            let mut upgraded = prior.clone();
            if forced_deny_rule_ids.contains(&upgraded.rule_id) {
                upgraded.verdict = FastVerdict::Deny;
            }
            let covered = rules.iter().any(|cur| {
                cur.rule_id == upgraded.rule_id
                    && cur.action_class == upgraded.action_class
                    && cur.match_kind == upgraded.match_kind
                    && cur.pattern == upgraded.pattern
                    && cur.agents == upgraded.agents
                    && floor_verdict_rank(cur.verdict) >= floor_verdict_rank(upgraded.verdict)
            });
            if !covered {
                rules.push(upgraded);
            }
        }

        if rules.is_empty() {
            rules.push(FloorRuleRecord {
                action_class: FastActionClass::Exec,
                verdict: FastVerdict::Deny,
                match_kind: FloorMatchKind::Contains,
                rule_id: "FLOOR-BASELINE-RM".to_string(),
                pattern: "rm -rf /".to_string(),
                agents: Vec::new(),
            });
        }

        let doc = FloorTableDocument {
            epoch,
            expires_at_unix_s: now_unix_s.saturating_add(FLOOR_TTL_SECS),
            signer_key_id: signing_key.key_id().to_string(),
            rules,
        };
        let bytes = encode_signed_floor_table(&doc, signing_key)
            .map_err(|err| FloorCompileError::Failed(err.to_string()))?;
        let digest_hex = sha256_hex(&bytes);

        crate::dir_guard::ensure_dir_secure(state_dir, true, dir_trust)
            .map_err(FloorCompileError::Failed)?;
        let floor_bin_path = state_dir.join("floor.bin");
        atomic_write_sync(state_dir, &floor_bin_path, &bytes, dir_trust)?;
        let pub_record = format!(
            "{}:{}\n",
            signing_key.key_id(),
            signing_key.public_key_b64()
        );
        let floor_pub_path = state_dir.join("floor.pub");
        atomic_write_sync(state_dir, &floor_pub_path, pub_record.as_bytes(), dir_trust)?;

        Ok(Self {
            epoch,
            digest_hex,
            doc,
        })
    }

    /// Floor verdict when the engine gave no answer. At an agent control point the
    /// engine-unavailable rows apply too; at the OS sensor they never do, because it also sees
    /// a person's own shell, which is never denied because the engine is down (`D-15`).
    #[must_use]
    pub fn evaluate_overload_fallback(
        &self,
        action_class_code: i32,
        control_point: i32,
        agent: &str,
        target: &str,
        command_line: &str,
    ) -> (FastVerdict, String, String) {
        let reach = if control_point == WireControlPoint::Sensor as i32 {
            EngineReach::Answered
        } else {
            EngineReach::Unavailable
        };
        self.evaluate(
            action_class_code,
            agent,
            target,
            command_line,
            &BTreeSet::new(),
            reach,
        )
    }

    pub fn evaluate_with_approvals(
        &self,
        action_class_code: i32,
        agent: &str,
        target: &str,
        command_line: &str,
        approved_rules: &BTreeSet<&str>,
    ) -> (FastVerdict, String, String) {
        self.evaluate(
            action_class_code,
            agent,
            target,
            command_line,
            approved_rules,
            EngineReach::Answered,
        )
    }

    fn evaluate(
        &self,
        action_class_code: i32,
        agent: &str,
        target: &str,
        command_line: &str,
        approved_rules: &BTreeSet<&str>,
        reach: EngineReach,
    ) -> (FastVerdict, String, String) {
        let Some(fast_cls) =
            WireActionClass::from_wire_i32(action_class_code).and_then(WireActionClass::to_fast)
        else {
            return (
                FastVerdict::Deny,
                "FLOOR-INVALID-ACTION".to_string(),
                "unspecified WireActionClass rejected under overload fallback".to_string(),
            );
        };
        let primary = if matches!(fast_cls, FastActionClass::Exec | FastActionClass::Elevate)
            && !command_line.trim().is_empty()
        {
            command_line
        } else {
            target
        };
        let both = [primary, target];
        let targets: &[&str] = if primary == target { &both[..1] } else { &both };
        let live_rules = self.doc.rules.iter().filter(|rule| {
            !(rule.verdict == FastVerdict::StepUp && approved_rules.contains(rule.rule_id.as_str()))
        });
        let Some(hit) = strictest_floor_match(live_rules, fast_cls, agent, targets, reach) else {
            return (
                FastVerdict::Allow,
                "FLOOR-OVERLOAD-ALLOW".to_string(),
                "no floor deny match under daemon overload fallback".to_string(),
            );
        };
        let msg = if hit.match_kind == FloorMatchKind::OnEngineLoss {
            ENGINE_UNAVAILABLE_REASON.to_string()
        } else {
            format!("floor fallback matched {} under overload", hit.rule_id)
        };
        (hit.verdict, hit.rule_id.clone(), msg)
    }
}

fn engine_unavailable_rule_id(class: FastActionClass) -> String {
    let label = WireActionClass::from_fast(class)
        .to_model()
        .map_or("unknown", ActionClass::as_str);
    format!("{ENGINE_UNAVAILABLE_RULE_PREFIX}{label}")
}

struct TempFileCleanup<'a> {
    path: &'a Path,
    armed: bool,
}

impl Drop for TempFileCleanup<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(self.path);
        }
    }
}

fn atomic_write_sync(
    state_dir: &Path,
    path: &Path,
    bytes: &[u8],
    dir_trust: DirTrust,
) -> Result<(), FloorCompileError> {
    check_no_ancestor_symlinks(path).map_err(|err| FloorCompileError::Failed(err.to_string()))?;
    let suffix: String = grdr_wire::generate_nonce()
        .map_err(|err| FloorCompileError::Failed(format!("floor temp nonce: {err}")))?
        .chars()
        .take(12)
        .collect();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| FloorCompileError::Failed("invalid floor target path".to_string()))?;
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{suffix}"));
    let mut cleanup = TempFileCleanup {
        path: &tmp,
        armed: true,
    };
    {
        let mut f = open_nofollow_file(&tmp, OpenNofollowAccess::CreateNew, 0o644)
            .map_err(|err| FloorCompileError::Failed(err.to_string()))?;
        f.write_all(bytes)
            .map_err(|err| FloorCompileError::Failed(format!("write tmp: {err}")))?;
        f.sync_all()
            .map_err(|err| FloorCompileError::Failed(format!("fsync tmp: {err}")))?;
        if dir_trust == DirTrust::PrivilegedOwned {
            apply_protected_floor_read_access_on_handle(&f)?;
        }
    }
    fs::rename(&tmp, path)
        .map_err(|err| FloorCompileError::Failed(format!("rename floor file: {err}")))?;
    cleanup.armed = false;
    sync_parent_dir(state_dir).map_err(|err| FloorCompileError::Failed(err.to_string()))?;
    Ok(())
}

fn apply_protected_floor_read_access_on_handle(file: &fs::File) -> Result<(), FloorCompileError> {
    #[cfg(windows)]
    {
        let proxy_sid = declared_proxy_service_sid()?;
        grdr_peer_os::win_peer::apply_service_readable_dacl_to_handle(file, proxy_sid, true)
            .map_err(|err| FloorCompileError::Failed(err.to_string()))
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        Ok(())
    }
}

#[cfg(windows)]
fn declared_proxy_service_sid() -> Result<&'static str, FloorCompileError> {
    use grdr_wire::windows_identity::{DeclaredWindowsIdentities, WindowsServiceRole};
    let ids = DeclaredWindowsIdentities::embedded().map_err(FloorCompileError::Failed)?;
    ids.service(WindowsServiceRole::Proxy)
        .map(|svc| svc.service_sid.as_str())
        .ok_or_else(|| {
            FloorCompileError::Failed("missing declared Windows proxy service identity".into())
        })
}

#[cfg(all(test, windows))]
fn grant_protected_floor_read_access(path: &Path) -> Result<(), FloorCompileError> {
    let proxy_sid = declared_proxy_service_sid()?;
    grdr_peer_os::win_peer::ensure_service_readable_private_file(path, proxy_sid)
        .map_err(|err| FloorCompileError::Failed(err.to_string()))
}

const fn map_action_class(cls: ActionClass) -> FastActionClass {
    match cls {
        ActionClass::Exec => FastActionClass::Exec,
        ActionClass::FileRead => FastActionClass::FileRead,
        ActionClass::FileWrite => FastActionClass::FileWrite,
        ActionClass::FileDelete => FastActionClass::FileDelete,
        ActionClass::NetConnect => FastActionClass::NetConnect,
        ActionClass::NetRequest => FastActionClass::NetRequest,
        ActionClass::LlmRequest => FastActionClass::LlmRequest,
        ActionClass::McpConnect => FastActionClass::McpConnect,
        ActionClass::McpCall => FastActionClass::McpCall,
        ActionClass::CredUse => FastActionClass::CredUse,
        ActionClass::AgentSpawn => FastActionClass::AgentSpawn,
        ActionClass::ConfigChange => FastActionClass::ConfigChange,
        ActionClass::Elevate => FastActionClass::Elevate,
        ActionClass::UiAct => FastActionClass::UiAct,
        ActionClass::DataFlow => FastActionClass::DataFlow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_dir(tag: &str) -> std::path::PathBuf {
        crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-floor-engine-loss-{tag}-{}",
            uuid::Uuid::now_v7().simple()
        ))
    }

    fn compile(
        packs: &[PolicyPack],
        prior: &[FloorRuleRecord],
        engine_required: bool,
    ) -> CompiledFloorCache {
        let key = SigningKeypair::generate().unwrap();
        CompiledFloorCache::compile_and_write(
            packs,
            prior,
            &BTreeSet::new(),
            engine_required,
            DirTrust::UserOwned,
            1,
            1_900_000_000,
            &state_dir("compile"),
            &key,
        )
        .unwrap()
    }

    fn verdict(
        floor: &CompiledFloorCache,
        class: WireActionClass,
        control_point: WireControlPoint,
        target: &str,
    ) -> (FastVerdict, String) {
        let (v, rule_id, _) = floor.evaluate_overload_fallback(
            class as i32,
            control_point as i32,
            "claude-code",
            target,
            target,
        );
        (v, rule_id)
    }

    fn pack_with(id: &str, rule_id: &str, mode: Mode, class: ActionClass) -> PolicyPack {
        let mut pack = essentials_pack();
        pack.id = id.to_owned();
        pack.rules.truncate(1);
        if let Some(rule) = pack.rules.first_mut() {
            rule.id = rule_id.to_owned();
            rule.mode = mode;
            rule.enabled = true;
            rule.matcher.action_classes = vec![class];
            rule.matcher.target_prefixes = vec!["/srv/never".to_owned()];
            rule.matcher.target_contains = Vec::new();
            rule.matcher.agents = Vec::new();
        }
        pack
    }

    #[test]
    fn block_enforced_classes_are_denied_without_the_engine_under_their_own_rule_id() {
        let floor = compile(&[], &[], true);
        for (class, target) in [
            (WireActionClass::Exec, "ls -la"),
            (WireActionClass::FileWrite, "/work/src/main.rs"),
            (WireActionClass::FileDelete, "/work/tmp.txt"),
            (WireActionClass::ConfigChange, "/work/app.toml"),
        ] {
            let (v, rule_id) = verdict(&floor, class, WireControlPoint::Hook, target);
            assert_eq!(v, FastVerdict::Deny, "{class:?} -> {rule_id}");
            assert!(
                rule_id.starts_with(ENGINE_UNAVAILABLE_RULE_PREFIX),
                "{class:?} must not credit an unrelated rule: {rule_id}"
            );
        }
        let (_, exec_id) = verdict(&floor, WireActionClass::Exec, WireControlPoint::Hook, "ls");
        assert_eq!(exec_id, "system.engine-unavailable.exec");
    }

    #[test]
    fn ask_only_and_unenforced_classes_stay_allowed_without_the_engine() {
        let ask_pack = pack_with("pack.ask", "ask.net", Mode::Ask, ActionClass::NetRequest);
        let floor = compile(&[ask_pack], &[], true);
        for (class, target) in [
            (WireActionClass::NetRequest, "https://example.com"),
            (WireActionClass::McpCall, "github.list_issues"),
        ] {
            let (v, rule_id) = verdict(&floor, class, WireControlPoint::Hook, target);
            assert_eq!(
                (v, rule_id.as_str()),
                (FastVerdict::Allow, "FLOOR-OVERLOAD-ALLOW"),
                "{class:?}"
            );
        }
    }

    #[test]
    fn engine_rows_never_apply_at_the_sensor_while_the_engine_answers_or_when_not_required() {
        let floor = compile(&[], &[], true);
        let (v, rule_id) = verdict(
            &floor,
            WireActionClass::Exec,
            WireControlPoint::Sensor,
            "ls",
        );
        assert_eq!(
            (v, rule_id.as_str()),
            (FastVerdict::Allow, "FLOOR-OVERLOAD-ALLOW")
        );
        let (v, _, _) = floor.evaluate_with_approvals(
            WireActionClass::FileWrite as i32,
            "claude-code",
            "/work/src/main.rs",
            "",
            &BTreeSet::new(),
        );
        assert_eq!(v, FastVerdict::Allow);
        let user = compile(&[], &[], false);
        assert!(
            user.doc
                .rules
                .iter()
                .all(|rule| rule.match_kind != FloorMatchKind::OnEngineLoss)
        );
    }

    #[test]
    fn engine_rows_follow_the_current_packs_and_are_not_carried_over() {
        let egress = pack_with(
            "pack.egress",
            "egress.block",
            Mode::Block,
            ActionClass::NetRequest,
        );
        let first = compile(&[egress], &[], true);
        let (v, rule_id) = verdict(
            &first,
            WireActionClass::NetRequest,
            WireControlPoint::Hook,
            "https://example.com",
        );
        assert_eq!(
            (v, rule_id.as_str()),
            (FastVerdict::Deny, "system.engine-unavailable.net.request")
        );
        let next = compile(&[], &first.doc.rules, true);
        let (v, _) = verdict(
            &next,
            WireActionClass::NetRequest,
            WireControlPoint::Hook,
            "https://example.com",
        );
        assert_eq!(
            v,
            FastVerdict::Allow,
            "a removed pack must not leave a class denied"
        );
        assert!(
            next.doc
                .rules
                .iter()
                .any(|rule| rule.rule_id == "egress.block"),
            "pattern rows still never weaken (D-02)"
        );
    }

    #[cfg(windows)]
    #[test]
    fn protected_floor_grant_refuses_foreign_user_owner_without_bypass() {
        let key = SigningKeypair::generate().unwrap();
        let dir = state_dir("protected-foreign");
        crate::dir_guard::ensure_dir_secure(&dir, true, DirTrust::UserOwned).unwrap();
        let floor = CompiledFloorCache::compile_and_write(
            &[],
            &[],
            &BTreeSet::new(),
            true,
            DirTrust::UserOwned,
            1,
            1_900_000_000,
            &dir,
            &key,
        )
        .expect("user floor compile");
        assert!(!floor.digest_hex.is_empty());
        let caller = grdr_peer_os::win_peer::current_process_sid().expect("caller sid");
        // An elevated admin's files are owned by Administrators, a privileged owner the grant accepts.
        let elevated = grdr_peer_os::windows_pid_is_elevated_admin(std::process::id())
            .expect("elevation probe");
        if !elevated
            && !grdr_wire::windows_identity::DeclaredWindowsIdentities::embedded()
                .expect("ids")
                .is_trusted_service_sid(&caller)
        {
            let err = grant_protected_floor_read_access(&dir.join("floor.bin"))
                .expect_err("non-privileged owner must be rejected by Protected floor ACL grant");
            assert!(matches!(err, FloorCompileError::Failed(_)));
        }
    }

    #[test]
    fn a_cedar_rule_without_static_patterns_adds_no_whole_class_row() {
        let mut pack = pack_with(
            "pack.cedar",
            "cedar.dynamic",
            Mode::Block,
            ActionClass::Exec,
        );
        if let Some(rule) = pack.rules.first_mut() {
            rule.matcher.target_prefixes = Vec::new();
            rule.cedar = Some("forbid (principal, action, resource);".to_owned());
        }
        let floor = compile(&[pack], &[], false);
        assert!(
            floor
                .doc
                .rules
                .iter()
                .all(|rule| rule.rule_id != "cedar.dynamic"),
            "the engine decides this rule; the floor holds no row for it"
        );
        let (v, rule_id) = verdict(&floor, WireActionClass::Exec, WireControlPoint::Hook, "ls");
        assert_eq!(
            (v, rule_id.as_str()),
            (FastVerdict::Allow, "FLOOR-OVERLOAD-ALLOW"),
        );
    }

    #[test]
    fn a_cedar_rule_with_lowered_patterns_denies_every_spelling_of_its_paths() {
        let mut pack = pack_with(
            "pack.cedar",
            "cedar.control",
            Mode::Block,
            ActionClass::FileWrite,
        );
        if let Some(rule) = pack.rules.first_mut() {
            rule.matcher.target_prefixes = Vec::new();
            rule.matcher.target_contains = vec!["lowered/needle.txt".to_owned()];
            rule.cedar = Some("forbid (principal, action, resource);".to_owned());
        }
        let floor = compile(&[pack], &[], false);
        for target in [
            "/work/lowered/needle.txt",
            r"C:\work\lowered\needle.txt",
            "/work/app/../lowered/./needle.txt",
        ] {
            let (v, rule_id) = verdict(
                &floor,
                WireActionClass::FileWrite,
                WireControlPoint::Hook,
                target,
            );
            assert_eq!(
                (v, rule_id.as_str()),
                (FastVerdict::Deny, "cedar.control"),
                "{target}"
            );
        }
        let (v, _) = verdict(
            &floor,
            WireActionClass::FileWrite,
            WireControlPoint::Hook,
            "/work/src/main.rs",
        );
        assert_eq!(v, FastVerdict::Allow);
    }
}
