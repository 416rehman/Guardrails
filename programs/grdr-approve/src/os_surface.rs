// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::io::{self, BufRead, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use grdr_model::InstallProfile;
use grdr_strings::MessageKey;
use grdr_ui_model::{ApprovalChoice, format_duration, say};

use crate::error::ApproveError;
pub use crate::os_presence::{EvidenceRequest, StepUpEvidence, collect_evidence};
use crate::prompt::{CanonicalApprovalPrompt, delay_seconds, format_prompt_plain};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SurfaceMode {
    Auto,
    Native,
    Terminal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeLockOutcome {
    Elapsed,
    Cancelled,
}

pub trait ApprovalSurface {
    fn present_prompt(
        &self,
        prompt: &CanonicalApprovalPrompt,
    ) -> Result<ApprovalChoice, ApproveError>;

    fn collect_evidence(
        &self,
        request: &EvidenceRequest<'_>,
    ) -> Result<StepUpEvidence, ApproveError> {
        collect_evidence(request)
    }

    /// Holds the change back for `seconds`, with a way to cancel, before anything is submitted.
    fn wait_time_lock(
        &self,
        prompt: &CanonicalApprovalPrompt,
        seconds: u64,
    ) -> Result<TimeLockOutcome, ApproveError> {
        terminal_time_lock(prompt, seconds)
    }
}

pub struct OsApprovalSurface {
    pub mode: SurfaceMode,
}

pub struct TerminalApprovalSurface;

impl OsApprovalSurface {
    fn use_native(&self, prompt: &CanonicalApprovalPrompt) -> Result<bool, ApproveError> {
        Ok(match self.mode {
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
        })
    }
}

impl ApprovalSurface for OsApprovalSurface {
    fn present_prompt(
        &self,
        prompt: &CanonicalApprovalPrompt,
    ) -> Result<ApprovalChoice, ApproveError> {
        if !self.use_native(prompt)? {
            return TerminalApprovalSurface.present_prompt(prompt);
        }
        present_native_dialog(prompt, None)
    }

    fn wait_time_lock(
        &self,
        prompt: &CanonicalApprovalPrompt,
        seconds: u64,
    ) -> Result<TimeLockOutcome, ApproveError> {
        #[cfg(windows)]
        if self.use_native(prompt)? {
            return crate::windows_dialog::present_time_lock(prompt, seconds);
        }
        terminal_time_lock(prompt, seconds)
    }
}

/// Minutes and seconds left, as `MM:SS`.
#[must_use]
pub fn clock_label(seconds: u64) -> String {
    format!("{:02}:{:02}", seconds / 60, seconds % 60)
}

fn terminal_time_lock(
    prompt: &CanonicalApprovalPrompt,
    seconds: u64,
) -> Result<TimeLockOutcome, ApproveError> {
    let mut stderr = io::stderr().lock();
    writeln!(
        stderr,
        "{}",
        say(
            prompt.locale,
            MessageKey::ApproveTimeLockCounting,
            &[("clock", &clock_label(seconds))]
        )
    )
    .map_err(|e| ApproveError::DeniedOrInvalid(format!("failed writing time lock text: {e}")))?;
    drop(stderr);
    std::thread::sleep(Duration::from_secs(seconds));
    Ok(TimeLockOutcome::Elapsed)
}

impl ApprovalSurface for TerminalApprovalSurface {
    fn present_prompt(
        &self,
        prompt: &CanonicalApprovalPrompt,
    ) -> Result<ApprovalChoice, ApproveError> {
        let mut stderr = io::stderr().lock();
        let arm_duration = format_duration(prompt.locale, delay_seconds(prompt.arm_delay_ms));
        writeln!(stderr, "{}", format_prompt_plain(prompt)).map_err(|e| {
            ApproveError::DeniedOrInvalid(format!("failed writing terminal prompt: {e}"))
        })?;
        writeln!(
            stderr,
            "{}",
            say(
                prompt.locale,
                MessageKey::ApproveHintArming,
                &[("duration", &arm_duration)]
            )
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

        writeln!(
            stderr,
            "{}",
            say(prompt.locale, MessageKey::ApproveHintReady, &[])
        )
        .map_err(|e| {
            ApproveError::DeniedOrInvalid(format!("failed writing terminal choices: {e}"))
        })?;
        for (idx, choice) in prompt.choices.iter().enumerate() {
            writeln!(stderr, "  {idx}) {}", prompt.button_label(*choice)).map_err(|e| {
                ApproveError::DeniedOrInvalid(format!("failed writing choice line: {e}"))
            })?;
        }
        write!(stderr, "[0] ").map_err(|e| {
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

#[cfg(feature = "dev")]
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

#[cfg(unix)]
fn dialog_title(prompt: &CanonicalApprovalPrompt) -> String {
    say(prompt.locale, MessageKey::ApproveDialogTitle, &[])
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
    let title = dialog_title(prompt);
    let osascript_bin =
        crate::os_presence::resolve_pinned_posix_binary(&["/usr/bin/osascript"], "osascript")?;
    let mut cmd = std::process::Command::new(osascript_bin);
    if prompt.choices.as_slice() == [ApprovalChoice::Deny] {
        cmd.args([
            "-e",
            "on run argv",
            "-e",
            "display dialog (item 1 of argv) buttons {item 2 of argv} default button (item 2 of argv) with title (item 3 of argv)",
            "-e",
            "end run",
            "--",
            &body,
            &prompt.button_label(ApprovalChoice::Deny),
            &title,
        ]);
    } else if prompt.choices.len() == 2 {
        let deny = prompt.button_label(ApprovalChoice::Deny);
        let allow = prompt.button_label(ApprovalChoice::AllowOnce);
        cmd.args([
            "-e",
            "on run argv",
            "-e",
            "display dialog (item 1 of argv) buttons {item 2 of argv, item 3 of argv} default button (item 2 of argv) with title (item 4 of argv)",
            "-e",
            "end run",
            "--",
            &body,
            &deny,
            &allow,
            &title,
        ]);
    } else {
        cmd.args([
            "-e",
            "on run argv",
            "-e",
            "choose from list (items 4 thru -1 of argv) with title (item 2 of argv) with prompt (item 1 of argv) default items {item 4 of argv} OK button name (item 3 of argv) cancel button name (item 4 of argv)",
            "-e",
            "end run",
            "--",
            &body,
            &title,
            &say(prompt.locale, MessageKey::ApproveButtonConfirm, &[]),
        ]);
        for c in &prompt.choices {
            cmd.arg(prompt.button_label(*c));
        }
    }
    let out = cmd
        .output()
        .map_err(|e| ApproveError::DeniedOrInvalid(format!("osascript failed: {e}")))?;
    if !out.status.success() {
        return Ok(ApprovalChoice::Deny);
    }
    let buttons: Vec<(ApprovalChoice, String)> = prompt
        .choices
        .iter()
        .map(|choice| (*choice, prompt.button_label(*choice)))
        .collect();
    Ok(choice_from_osascript_output(
        &buttons,
        &String::from_utf8_lossy(&out.stdout),
    ))
}

/// The choice an `osascript` dialog reported. `display dialog` prints `button returned:<label>`
/// and `choose from list` prints the label; only a label equal to a button's whole label counts,
/// so a button whose label contains another's never answers for it.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn choice_from_osascript_output(
    buttons: &[(ApprovalChoice, String)],
    output: &str,
) -> ApprovalChoice {
    let answer = output.trim();
    let answer = answer.strip_prefix("button returned:").unwrap_or(answer);
    let answer = answer.split(", gave up:").next().unwrap_or(answer).trim();
    buttons
        .iter()
        .find(|(_, label)| label == answer)
        .map_or(ApprovalChoice::Deny, |(choice, _)| *choice)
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
    let title = dialog_title(prompt);
    let deny = prompt.button_label(ApprovalChoice::Deny);
    let allow = prompt.button_label(ApprovalChoice::AllowOnce);
    if let Ok(zenity_bin) = crate::os_presence::resolve_pinned_posix_binary(
        &["/usr/bin/zenity", "/bin/zenity"],
        "zenity",
    ) {
        let mut cmd = std::process::Command::new(zenity_bin);
        if prompt.choices.as_slice() == [ApprovalChoice::Deny] {
            cmd.args([
                "--info",
                "--no-markup",
                &format!("--title={title}"),
                &format!("--text={body}"),
                &format!("--ok-label={deny}"),
            ]);
            if cmd.output().is_ok() {
                return Ok(ApprovalChoice::Deny);
            }
        } else if prompt.choices.len() == 2 {
            cmd.args([
                "--question",
                "--no-markup",
                &format!("--title={title}"),
                &format!("--text={body}"),
                &format!("--ok-label={allow}"),
                &format!("--cancel-label={deny}"),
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
                &format!("--title={title}"),
                &format!("--text={body}"),
                "--column=",
                "--column=",
                &format!("--cancel-label={deny}"),
            ]);
            for (idx, c) in prompt.choices.iter().enumerate() {
                cmd.arg(if idx == 0 { "TRUE" } else { "FALSE" });
                cmd.arg(prompt.button_label(*c));
            }
            if let Ok(out) = cmd.output() {
                if !out.status.success() {
                    return Ok(ApprovalChoice::Deny);
                }
                let text = String::from_utf8_lossy(&out.stdout);
                return Ok(prompt
                    .choices
                    .iter()
                    .find(|c| text.trim() == prompt.button_label(**c))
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

#[cfg(test)]
mod osascript_tests {
    use super::*;

    fn buttons() -> Vec<(ApprovalChoice, String)> {
        vec![
            (ApprovalChoice::Deny, "Deny".to_owned()),
            (ApprovalChoice::AllowOnce, "Allow".to_owned()),
            (
                ApprovalChoice::AllowSession,
                "Allow for the session".to_owned(),
            ),
        ]
    }

    #[test]
    fn a_whole_label_answers_and_a_label_inside_another_does_not() {
        assert_eq!(
            choice_from_osascript_output(&buttons(), "button returned:Allow\n"),
            ApprovalChoice::AllowOnce
        );
        assert_eq!(
            choice_from_osascript_output(&buttons(), "Allow for the session\n"),
            ApprovalChoice::AllowSession
        );
        assert_eq!(
            choice_from_osascript_output(
                &buttons(),
                "button returned:Allow it anyway, gave up:false"
            ),
            ApprovalChoice::Deny
        );
        assert_eq!(
            choice_from_osascript_output(&buttons(), "Do not Allow"),
            ApprovalChoice::Deny
        );
        assert_eq!(
            choice_from_osascript_output(&buttons(), ""),
            ApprovalChoice::Deny
        );
    }
}
