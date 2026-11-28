// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::io::{self, BufRead, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use grdr_model::InstallProfile;
use grdr_ui_model::ApprovalChoice;

use crate::error::ApproveError;
pub use crate::os_presence::{
    StepUpEvidence, VerificationMethod, verify_os_presence, verify_os_presence_bound,
};
use crate::prompt::{CanonicalApprovalPrompt, RequiredGrade, format_prompt_plain};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SurfaceMode {
    Auto,
    Native,
    Terminal,
}

pub trait ApprovalSurface {
    fn present_prompt(
        &self,
        prompt: &CanonicalApprovalPrompt,
    ) -> Result<ApprovalChoice, ApproveError>;

    fn verify_presence(
        &self,
        grade: RequiredGrade,
        install_profile: InstallProfile,
        reason: &str,
    ) -> Result<StepUpEvidence, ApproveError>;

    fn verify_presence_bound(
        &self,
        grade: RequiredGrade,
        install_profile: InstallProfile,
        reason: &str,
        challenge_nonce: &str,
        action_digest: &str,
    ) -> Result<StepUpEvidence, ApproveError>;
}

pub struct OsApprovalSurface {
    pub mode: SurfaceMode,
}

pub struct TerminalApprovalSurface;

impl ApprovalSurface for OsApprovalSurface {
    fn present_prompt(
        &self,
        prompt: &CanonicalApprovalPrompt,
    ) -> Result<ApprovalChoice, ApproveError> {
        let use_native = match self.mode {
            SurfaceMode::Native => true,
            SurfaceMode::Terminal => {
                if prompt.install_profile == InstallProfile::Protected {
                    return Err(ApproveError::StepUpFailed(
                        "Protected profile forbids terminal approval downgrade".to_owned(),
                    ));
                }
                false
            }
            SurfaceMode::Auto => {
                if prompt.install_profile == InstallProfile::Protected {
                    if std::env::var_os("GRDR_APPROVE_TTY").is_some() {
                        return Err(ApproveError::StepUpFailed(
                            "Protected profile ignores GRDR_APPROVE_TTY downgrade".to_owned(),
                        ));
                    }
                    if !can_present_native_gui() {
                        return Err(ApproveError::StepUpFailed(
                            "Protected profile requires native GUI session".to_owned(),
                        ));
                    }
                    true
                } else {
                    can_present_native_gui()
                }
            }
        };
        if !use_native {
            return TerminalApprovalSurface.present_prompt(prompt);
        }
        present_native_dialog(prompt, None)
    }

    fn verify_presence(
        &self,
        grade: RequiredGrade,
        install_profile: InstallProfile,
        reason: &str,
    ) -> Result<StepUpEvidence, ApproveError> {
        verify_os_presence(grade, install_profile, reason)
    }

    fn verify_presence_bound(
        &self,
        grade: RequiredGrade,
        install_profile: InstallProfile,
        reason: &str,
        challenge_nonce: &str,
        action_digest: &str,
    ) -> Result<StepUpEvidence, ApproveError> {
        verify_os_presence_bound(
            grade,
            install_profile,
            reason,
            challenge_nonce,
            action_digest,
        )
    }
}

impl ApprovalSurface for TerminalApprovalSurface {
    fn present_prompt(
        &self,
        prompt: &CanonicalApprovalPrompt,
    ) -> Result<ApprovalChoice, ApproveError> {
        let mut stderr = io::stderr().lock();
        writeln!(stderr, "{}", format_prompt_plain(prompt)).map_err(|e| {
            ApproveError::DeniedOrInvalid(format!("failed writing terminal prompt: {e}"))
        })?;
        writeln!(
            stderr,
            "Arming decision controls ({} ms ethical delay)...",
            prompt.arm_delay_ms
        )
        .map_err(|e| {
            ApproveError::DeniedOrInvalid(format!("failed writing terminal delay prompt: {e}"))
        })?;
        stderr.flush().map_err(|e| {
            ApproveError::DeniedOrInvalid(format!("failed flushing terminal prompt: {e}"))
        })?;
        let started = Instant::now();
        std::thread::sleep(Duration::from_millis(prompt.arm_delay_ms));
        if started.elapsed() < Duration::from_millis(prompt.arm_delay_ms) {
            return Err(ApproveError::DeniedOrInvalid(
                "arming delay interrupted".to_owned(),
            ));
        }

        writeln!(stderr, "Choices [default: 0 = Deny]:").map_err(|e| {
            ApproveError::DeniedOrInvalid(format!("failed writing terminal choices: {e}"))
        })?;
        for (idx, choice) in prompt.choices.iter().enumerate() {
            writeln!(stderr, "  {idx}) {}", choice.label()).map_err(|e| {
                ApproveError::DeniedOrInvalid(format!("failed writing choice line: {e}"))
            })?;
        }
        write!(stderr, "Select choice [0]: ").map_err(|e| {
            ApproveError::DeniedOrInvalid(format!("failed writing selection prompt: {e}"))
        })?;
        stderr.flush().map_err(|e| {
            ApproveError::DeniedOrInvalid(format!("failed flushing selection prompt: {e}"))
        })?;
        drop(stderr);

        let mut line = String::new();
        let stdin = io::stdin();
        let bytes = stdin.lock().read_line(&mut line).map_err(|e| {
            ApproveError::DeniedOrInvalid(format!("failed reading decision input: {e}"))
        })?;
        if bytes == 0 {
            return Ok(ApprovalChoice::Deny);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "0" {
            return Ok(ApprovalChoice::Deny);
        }
        let Ok(index) = trimmed.parse::<usize>() else {
            return Ok(ApprovalChoice::Deny);
        };
        Ok(prompt
            .choices
            .get(index)
            .copied()
            .unwrap_or(ApprovalChoice::Deny))
    }

    fn verify_presence(
        &self,
        grade: RequiredGrade,
        install_profile: InstallProfile,
        reason: &str,
    ) -> Result<StepUpEvidence, ApproveError> {
        verify_os_presence(grade, install_profile, reason)
    }

    fn verify_presence_bound(
        &self,
        grade: RequiredGrade,
        install_profile: InstallProfile,
        reason: &str,
        challenge_nonce: &str,
        action_digest: &str,
    ) -> Result<StepUpEvidence, ApproveError> {
        verify_os_presence_bound(
            grade,
            install_profile,
            reason,
            challenge_nonce,
            action_digest,
        )
    }
}

#[must_use]
pub fn can_present_native_gui() -> bool {
    if std::env::var_os("GRDR_APPROVE_TTY").is_some() {
        return false;
    }
    #[cfg(windows)]
    {
        true
    }
    #[cfg(target_os = "macos")]
    {
        true
    }
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some()
    }
}

pub fn render_native_preview_png(
    prompt: &CanonicalApprovalPrompt,
    png_out: &Path,
) -> Result<(), ApproveError> {
    present_native_dialog(prompt, Some(png_out)).map(|_| ())
}

fn present_native_dialog(
    prompt: &CanonicalApprovalPrompt,
    capture_png: Option<&Path>,
) -> Result<ApprovalChoice, ApproveError> {
    #[cfg(windows)]
    {
        crate::windows_dialog::present_windows_dialog(prompt, capture_png)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = capture_png;
        present_macos_dialog(prompt)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = capture_png;
        present_linux_dialog(prompt, prompt.install_profile)
    }
}

#[cfg(target_os = "macos")]
fn present_macos_dialog(prompt: &CanonicalApprovalPrompt) -> Result<ApprovalChoice, ApproveError> {
    let started = Instant::now();
    std::thread::sleep(Duration::from_millis(prompt.arm_delay_ms));
    if started.elapsed() < Duration::from_millis(prompt.arm_delay_ms) {
        return Err(ApproveError::DeniedOrInvalid(
            "arming delay interrupted".to_owned(),
        ));
    }
    let body = format_prompt_plain(prompt);
    let osascript_bin =
        crate::os_presence::resolve_pinned_posix_binary(&["/usr/bin/osascript"], "osascript")?;
    let mut cmd = std::process::Command::new(osascript_bin);
    if prompt.choices.len() <= 2 {
        cmd.args([
            "-e",
            "on run argv",
            "-e",
            "display dialog (item 1 of argv) buttons {\"Deny\", \"Allow once\"} default button \"Deny\" with title \"Guardrails Approval\"",
            "-e",
            "end run",
            "--",
            &body,
        ]);
    } else {
        cmd.args([
            "-e",
            "on run argv",
            "-e",
            "choose from list (items 2 thru -1 of argv) with title \"Guardrails Approval\" with prompt (item 1 of argv) default items {\"Deny\"} OK button name \"Confirm\" cancel button name \"Deny\"",
            "-e",
            "end run",
            "--",
            &body,
        ]);
        for c in &prompt.choices {
            cmd.arg(c.label());
        }
    }
    let out = cmd
        .output()
        .map_err(|e| ApproveError::DeniedOrInvalid(format!("osascript failed: {e}")))?;
    if !out.status.success() {
        return Ok(ApprovalChoice::Deny);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(prompt
        .choices
        .iter()
        .find(|c| text.contains(c.label()))
        .copied()
        .unwrap_or(ApprovalChoice::Deny))
}

#[cfg(target_os = "linux")]
fn present_linux_dialog(
    prompt: &CanonicalApprovalPrompt,
    install_profile: InstallProfile,
) -> Result<ApprovalChoice, ApproveError> {
    use std::io::IsTerminal;
    let started = Instant::now();
    std::thread::sleep(Duration::from_millis(prompt.arm_delay_ms));
    if started.elapsed() < Duration::from_millis(prompt.arm_delay_ms) {
        return Err(ApproveError::DeniedOrInvalid(
            "arming delay interrupted".to_owned(),
        ));
    }
    let body = format_prompt_plain(prompt);
    if let Ok(zenity_bin) = crate::os_presence::resolve_pinned_posix_binary(
        &["/usr/bin/zenity", "/bin/zenity"],
        "zenity",
    ) {
        let mut cmd = std::process::Command::new(zenity_bin);
        if prompt.choices.len() <= 2 {
            cmd.args([
                "--question",
                "--no-markup",
                "--title=Guardrails Approval",
                &format!("--text={body}"),
                "--ok-label=Allow once",
                "--cancel-label=Deny",
                "--default-cancel",
            ]);
            if let Ok(out) = cmd.output() {
                return Ok(if out.status.success() {
                    ApprovalChoice::AllowOnce
                } else {
                    ApprovalChoice::Deny
                });
            }
        } else {
            cmd.args([
                "--list",
                "--radiolist",
                "--no-markup",
                "--title=Guardrails Approval",
                &format!("--text={body}"),
                "--column=Select",
                "--column=Decision",
                "--ok-label=Confirm",
                "--cancel-label=Deny",
            ]);
            for (idx, c) in prompt.choices.iter().enumerate() {
                cmd.arg(if idx == 0 { "TRUE" } else { "FALSE" });
                cmd.arg(c.label());
            }
            if let Ok(out) = cmd.output() {
                if !out.status.success() {
                    return Ok(ApprovalChoice::Deny);
                }
                let text = String::from_utf8_lossy(&out.stdout);
                return Ok(prompt
                    .choices
                    .iter()
                    .find(|c| text.trim() == c.label())
                    .copied()
                    .unwrap_or(ApprovalChoice::Deny));
            }
        }
    }
    if install_profile == InstallProfile::Protected || !std::io::stdin().is_terminal() {
        return Err(ApproveError::StepUpFailed(
            "no trusted graphical approval dialog available on Linux".to_owned(),
        ));
    }
    TerminalApprovalSurface.present_prompt(prompt)
}
