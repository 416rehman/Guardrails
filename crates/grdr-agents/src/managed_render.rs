// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fmt::Write as _;

use grdr_core::policy::{
    CompileOptions, CompiledRuleMeta, compile_down_for_target, compile_packs_with_options,
};
use grdr_model::{CodedError, KillSwitchState, PolicyPack};
use serde_json::{Map, Value, json};

use crate::catalogue::{AgentManifest, ManagedHookFormat};
use crate::hook_dialects::HookFormatState;
use crate::install_entries::{
    build_entry_for_manifest, format_hook_command, hook_command_argv, hook_root_key,
    written_timeout,
};

pub const MAX_MANAGED_EXECUTABLE_LEN: usize = 512;
pub const VENDOR_FAIL_CLOSED_MIN_EFFECTIVE_SESSIONS: u32 = 3;
const UNIX_HOOK_BASENAME: &str = "grdr-hook";
const WINDOWS_HOOK_BASENAME: &str = "grdr-hook.exe";

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ManagedHookOs {
    Linux,
    Macos,
    Windows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VendorFailClosedGate {
    #[default]
    DefaultOpen,
    PolicyBlock {
        self_test_passed: bool,
        consecutive_effective_sessions: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedHookDocument {
    pub catalogued_path: String,
    pub contents: String,
}

impl ManagedHookOs {
    #[must_use]
    pub const fn native() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::Macos
        } else {
            Self::Linux
        }
    }
}

impl VendorFailClosedGate {
    #[must_use]
    pub const fn allows_vendor_fail_closed(self) -> bool {
        matches!(
            self,
            Self::PolicyBlock {
                self_test_passed: true,
                consecutive_effective_sessions,
            } if consecutive_effective_sessions >= VENDOR_FAIL_CLOSED_MIN_EFFECTIVE_SESSIONS
        )
    }
}

pub fn compile_managed_hook_policy(
    packs: &[PolicyPack],
    kill_switch: &KillSwitchState,
) -> Result<Vec<CompiledRuleMeta>, CodedError> {
    let policy = compile_packs_with_options(
        packs,
        kill_switch,
        "system",
        "system",
        &CompileOptions::default(),
        jiff::Timestamp::now(),
    )
    .map_err(|_| managed_error("cannot compile the managed hook policy"))?;
    Ok(policy.active_rules)
}

pub fn validate_managed_hook_executable(path: &str, os: ManagedHookOs) -> Result<(), CodedError> {
    if path.is_empty()
        || path.len() > MAX_MANAGED_EXECUTABLE_LEN
        || path != path.trim()
        || path.chars().any(char::is_control)
    {
        return Err(managed_error(
            "hook executable path must be a bounded absolute installed path",
        ));
    }
    let (rest, separator, expected_leaf) = match os {
        ManagedHookOs::Windows => {
            let mut bytes = path.bytes();
            let valid_root = bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
                && bytes.next() == Some(b':')
                && bytes.next() == Some(b'\\');
            if !valid_root || path.contains('/') || path.ends_with('\\') {
                return Err(managed_error(
                    "Windows hook executable path must be an absolute drive path with no trailing separator",
                ));
            }
            let Some(rest) = path.get(3..) else {
                return Err(managed_error("incomplete Windows hook executable path"));
            };
            (rest, '\\', WINDOWS_HOOK_BASENAME)
        }
        ManagedHookOs::Linux | ManagedHookOs::Macos => {
            if !path.starts_with('/') || path.contains('\\') || path.ends_with('/') {
                return Err(managed_error(
                    "Unix hook executable path must be an absolute path with no trailing separator",
                ));
            }
            let Some(rest) = path.get(1..) else {
                return Err(managed_error("incomplete Unix hook executable path"));
            };
            (rest, '/', UNIX_HOOK_BASENAME)
        }
    };
    let mut last_segment = None;
    for segment in rest.split(separator) {
        if segment.is_empty()
            || matches!(segment, "." | "..")
            || !segment.bytes().all(is_allowed_path_segment_byte)
        {
            return Err(managed_error(
                "hook executable path contains disallowed segments or characters",
            ));
        }
        last_segment = Some(segment);
    }
    let matches_leaf = match os {
        ManagedHookOs::Windows => {
            last_segment.is_some_and(|leaf| leaf.eq_ignore_ascii_case(expected_leaf))
        }
        ManagedHookOs::Linux | ManagedHookOs::Macos => last_segment == Some(expected_leaf),
    };
    if !matches_leaf {
        return Err(managed_error(format!(
            "hook executable path must target `{expected_leaf}`"
        )));
    }
    Ok(())
}

pub fn render_managed_hook(
    manifest: &AgentManifest,
    executable: &str,
    os: ManagedHookOs,
    packs: &[PolicyPack],
    rules: &[CompiledRuleMeta],
    fail_closed: VendorFailClosedGate,
) -> Result<ManagedHookDocument, CodedError> {
    HookFormatState::require(manifest).map_err(managed_error)?;
    let paths = &manifest.routes.admin_config_paths;
    let path = match os {
        ManagedHookOs::Linux => &paths.linux,
        ManagedHookOs::Macos => &paths.macos,
        ManagedHookOs::Windows => &paths.windows,
    };
    let path = path
        .as_ref()
        .ok_or_else(|| managed_error("no managed settings path for this operating system"))?;
    let format = manifest
        .hook
        .managed_format
        .ok_or_else(|| managed_error("no managed settings format declared"))?;
    validate_managed_hook_executable(executable, os)?;
    let powershell_prefix =
        format == ManagedHookFormat::JsonPowershell && os == ManagedHookOs::Windows;
    let compile = || {
        compile_down_for_target(&manifest.id, packs, rules)
            .map_err(|_| managed_error("cannot compile managed policy"))
    };
    let build_entry = |event: &str| {
        let mut entry = build_entry_for_manifest(manifest, executable, event);
        if powershell_prefix
            && let Some(slot) = entry.get_mut("command")
            && let Some(cmd) = slot.as_str().map(|s| format!("& {s}"))
        {
            *slot = Value::String(cmd);
        }
        entry
    };
    let contents = match format {
        ManagedHookFormat::Json | ManagedHookFormat::JsonPowershell => {
            render_json(manifest, Map::new(), build_entry)?
        }
        ManagedHookFormat::PolicyJson => {
            let fields = serde_json::from_str(&compile()?.rendered)
                .map_err(|_| managed_error("compiled managed policy must be a JSON object"))?;
            let fail_closed_block = fail_closed.allows_vendor_fail_closed();
            render_json(manifest, fields, |event| {
                let mut entry = build_entry(event);
                if fail_closed_block
                    && let Some(handler) = entry
                        .get_mut("hooks")
                        .and_then(Value::as_array_mut)
                        .and_then(|hooks| hooks.first_mut())
                        .and_then(Value::as_object_mut)
                {
                    handler.insert("onFailure".to_owned(), json!("block"));
                }
                entry
            })?
        }
        ManagedHookFormat::RequirementsToml => {
            render_requirements(manifest, executable, &compile()?.rendered, os)?
        }
        ManagedHookFormat::PolicyDropIn => {
            let fields = Map::from_iter([
                ("allowManagedHooksOnly".to_owned(), json!(true)),
                (
                    "permissions".to_owned(),
                    json!({"disableBypassPermissionsMode": "disable"}),
                ),
            ]);
            render_json(manifest, fields, |event| {
                let mut args = hook_command_argv(manifest, executable, event);
                if !args.is_empty() {
                    args.remove(0);
                }
                json!({
                    "type": "command",
                    "exec": executable,
                    "args": args,
                    "timeoutSec": manifest.hook.timeout_ms.div_ceil(1000).max(1),
                })
            })?
        }
    };
    Ok(ManagedHookDocument {
        catalogued_path: path.clone(),
        contents,
    })
}

pub fn quote_hook_executable(path: &str, os: ManagedHookOs) -> Result<String, CodedError> {
    validate_managed_hook_executable(path, os)?;
    Ok(format!("\"{path}\""))
}

fn is_allowed_path_segment_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b' ' | b'.' | b'_' | b'-' | b'+')
}

fn render_json(
    manifest: &AgentManifest,
    mut fields: Map<String, Value>,
    build_entry: impl Fn(&str) -> Value,
) -> Result<String, CodedError> {
    if let Some(version) = manifest.hook.version_field {
        fields.insert("version".to_owned(), json!(version));
    }
    let hooks: Map<String, Value> = manifest
        .hook
        .events
        .iter()
        .map(|event| (event.clone(), json!([build_entry(event)])))
        .collect();
    fields.insert(hook_root_key(manifest).to_owned(), Value::Object(hooks));
    let json = serde_json::to_string_pretty(&fields)
        .map_err(|_| managed_error("cannot serialize managed settings"))?;
    Ok(format!("{json}\n"))
}

fn render_requirements(
    manifest: &AgentManifest,
    executable: &str,
    compiled: &str,
    os: ManagedHookOs,
) -> Result<String, CodedError> {
    let (separator, directory_key) = match os {
        ManagedHookOs::Windows => ('\\', "windows_managed_dir"),
        ManagedHookOs::Linux | ManagedHookOs::Macos => ('/', "managed_dir"),
    };
    let (dir, _) = executable
        .rsplit_once(separator)
        .filter(|(dir, _)| !dir.is_empty())
        .ok_or_else(|| managed_error("managed hook executable must have an install directory"))?;
    let dir = if matches!(os, ManagedHookOs::Windows) && dir.ends_with(':') {
        format!("{dir}\\")
    } else {
        dir.to_owned()
    };
    let mut contents = format!(
        "allow_managed_hooks_only = true\n{compiled}\n[features]\nhooks = true\n\n[hooks]\n{directory_key} = {dir}\n",
        dir = toml_string(&dir)
    );
    let timeout = written_timeout(manifest);
    for event in &manifest.hook.events {
        let command = toml_string(&format_hook_command(manifest, executable, event));
        let key = toml_string(event);
        let matcher = toml_string(manifest.hook.matcher.as_deref().unwrap_or(".*"));
        writeln!(
            contents,
            "\n[[hooks.{key}]]\nmatcher = {matcher}\n\n[[hooks.{key}.hooks]]\ntype = \"command\"\ncommand = {command}\ntimeout = {timeout}"
        )
        .map_err(|_| managed_error("cannot serialize managed requirements"))?;
    }
    Ok(contents)
}

fn toml_string(raw: &str) -> String {
    toml::Value::String(raw.to_owned()).to_string()
}

fn managed_error(message: impl Into<String>) -> CodedError {
    CodedError::new(
        "GRDR-AGENTS-0006",
        message,
        "Check that the agent supports managed settings and the hook executable has an absolute installed path.",
    )
}
