// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
use std::process::Command;

use grdr_model::InstallProfile;
use serde::{Deserialize, Serialize};

use crate::error::ApproveError;
use crate::prompt::RequiredGrade;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMethod {
    UserClick,
    WindowsHello,
    TouchId,
    Polkit,
    ElevatedToken,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpEvidence {
    pub grade: RequiredGrade,
    pub method: VerificationMethod,
    pub verified: bool,
    pub verified_at_unix_ms: u64,
    pub challenge_nonce: String,
    pub action_digest: String,
}

#[cfg(windows)]
const WINDOWS_G1_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
[Windows.Security.Credentials.UI.UserConsentVerifier, Windows.Security.Credentials.UI, ContentType=WindowsRuntime] | Out-Null
$avail = [Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync().GetAwaiter().GetResult()
if ($avail -ne 'Available') { Write-Output ('UNAVAILABLE:' + $avail); exit 2 }
$res = [Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($env:GRDR_AUTH_REASON).GetAwaiter().GetResult()
Write-Output $res.ToString()
"#;

#[cfg(windows)]
pub(crate) fn windows_powershell_exe() -> Result<std::path::PathBuf, ApproveError> {
    let root = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    let path = root
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    let _file = grdr_peer_os::fs_open::open_nofollow_file(
        &path,
        grdr_peer_os::fs_open::OpenNofollowAccess::ReadOnly,
        0o600,
    )
    .map_err(|e| {
        ApproveError::StepUpFailed(format!(
            "pinned Windows PowerShell unavailable at `{}`: {e}",
            path.display()
        ))
    })?;
    Ok(path)
}

fn bind_reason_with_challenge(
    reason: &str,
    challenge_nonce: &str,
    action_digest: &str,
) -> Result<String, ApproveError> {
    if challenge_nonce.trim().is_empty() || action_digest.trim().is_empty() {
        return Err(ApproveError::StepUpFailed(
            "OS verification requires non-empty challenge_nonce and action_digest".to_owned(),
        ));
    }
    let clean = grdr_strings::sanitize_untrusted_text(reason);
    let short_nonce: String = challenge_nonce.trim().chars().take(12).collect();
    let short_digest: String = action_digest.trim().chars().take(12).collect();
    Ok(format!("{clean} [ref {short_nonce}:{short_digest}]"))
}

pub fn verify_os_presence(
    grade: RequiredGrade,
    install_profile: InstallProfile,
    reason: &str,
) -> Result<StepUpEvidence, ApproveError> {
    if grade != RequiredGrade::G0Click {
        return Err(ApproveError::StepUpFailed(
            "G1/G2 presence verification requires bound challenge_nonce and action_digest"
                .to_owned(),
        ));
    }
    if install_profile == InstallProfile::Protected {
        return Err(ApproveError::StepUpFailed(
            "Protected profile forbids click-only G0 authorization".to_owned(),
        ));
    }
    let _ = reason;
    Ok(StepUpEvidence {
        grade,
        method: VerificationMethod::UserClick,
        verified: true,
        verified_at_unix_ms: current_unix_ms(),
        challenge_nonce: String::new(),
        action_digest: String::new(),
    })
}

pub fn verify_os_presence_bound(
    grade: RequiredGrade,
    install_profile: InstallProfile,
    reason: &str,
    challenge_nonce: &str,
    action_digest: &str,
) -> Result<StepUpEvidence, ApproveError> {
    if challenge_nonce.trim().is_empty() || action_digest.trim().is_empty() {
        return Err(ApproveError::StepUpFailed(
            "bound verification requires non-empty challenge_nonce and action_digest".to_owned(),
        ));
    }
    match grade {
        RequiredGrade::G0Click => {
            if install_profile == InstallProfile::Protected {
                return Err(ApproveError::StepUpFailed(
                    "Protected profile forbids click-only G0 authorization".to_owned(),
                ));
            }
            Ok(StepUpEvidence {
                grade,
                method: VerificationMethod::UserClick,
                verified: true,
                verified_at_unix_ms: current_unix_ms(),
                challenge_nonce: challenge_nonce.to_owned(),
                action_digest: action_digest.to_owned(),
            })
        }
        RequiredGrade::G1UserPresence => {
            let bound_reason = bind_reason_with_challenge(reason, challenge_nonce, action_digest)?;
            verify_g1_biometric(&bound_reason, challenge_nonce, action_digest)
        }
        RequiredGrade::G2StepUp => {
            let bound_reason = bind_reason_with_challenge(reason, challenge_nonce, action_digest)?;
            verify_g2_step_up(&bound_reason, challenge_nonce, action_digest)
        }
    }
}

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(windows)]
fn verify_g1_biometric(
    bound_reason: &str,
    challenge_nonce: &str,
    action_digest: &str,
) -> Result<StepUpEvidence, ApproveError> {
    let ps = windows_powershell_exe()?;
    let encoded = crate::windows_dialog::encode_utf16le_base64(WINDOWS_G1_SCRIPT);
    let out = Command::new(ps)
        .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
        .env("GRDR_AUTH_REASON", bound_reason)
        .output()
        .map_err(|e| ApproveError::StepUpFailed(format!("Windows Hello launch failed: {e}")))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if out.status.success() && stdout == "Verified" {
        return Ok(StepUpEvidence {
            grade: RequiredGrade::G1UserPresence,
            method: VerificationMethod::WindowsHello,
            verified: true,
            verified_at_unix_ms: current_unix_ms(),
            challenge_nonce: challenge_nonce.to_owned(),
            action_digest: action_digest.to_owned(),
        });
    }
    Err(ApproveError::StepUpFailed(format!(
        "Windows Hello verification did not verify ({stdout})"
    )))
}

#[cfg(unix)]
pub(crate) fn resolve_pinned_posix_binary(
    candidates: &[&str],
    label: &str,
) -> Result<std::path::PathBuf, ApproveError> {
    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
    for candidate in candidates {
        let path = std::path::Path::new(candidate);
        if let Ok(file) = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600)
            && verify_open_file_trust(&file, true).is_ok()
        {
            return Ok(path.to_path_buf());
        }
    }
    Err(ApproveError::StepUpFailed(format!(
        "pinned trusted {label} binary unavailable"
    )))
}

#[cfg(target_os = "macos")]
fn verify_g1_biometric(
    bound_reason: &str,
    challenge_nonce: &str,
    action_digest: &str,
) -> Result<StepUpEvidence, ApproveError> {
    let swift_bin = resolve_pinned_posix_binary(&["/usr/bin/swift"], "swift")?;
    let swift = "import LocalAuthentication; import Foundation;\
        let reason = ProcessInfo.processInfo.environment[\"GRDR_AUTH_REASON\"] ?? \"Confirm Guardrails ADR action\";\
        let ctx = LAContext(); var err: NSError?;\
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else { exit(2) };\
        let sem = DispatchSemaphore(value: 0); var ok = false;\
        ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { s, _ in ok = s; sem.signal() };\
        sem.wait(); exit(ok ? 0 : 1)";
    let out = Command::new(swift_bin)
        .args(["-e", swift])
        .env("GRDR_AUTH_REASON", bound_reason)
        .output()
        .map_err(|e| ApproveError::StepUpFailed(format!("Touch ID verification failed: {e}")))?;
    if out.status.success() {
        Ok(StepUpEvidence {
            grade: RequiredGrade::G1UserPresence,
            method: VerificationMethod::TouchId,
            verified: true,
            verified_at_unix_ms: current_unix_ms(),
            challenge_nonce: challenge_nonce.to_owned(),
            action_digest: action_digest.to_owned(),
        })
    } else {
        Err(ApproveError::StepUpFailed(
            "Touch ID / device owner authentication failed or cancelled".to_owned(),
        ))
    }
}

#[cfg(target_os = "linux")]
fn ensure_wayland_session() -> Result<(), ApproveError> {
    let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    let session_type = std::env::var("XDG_SESSION_TYPE")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !has_wayland || session_type == "x11" {
        return Err(ApproveError::StepUpFailed(
            "X11/non-Wayland session cannot assert trusted G1 presence (design/28 section 7); Wayland session required".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_pkcheck_process_arg() -> Result<String, ApproveError> {
    let stat = std::fs::read_to_string("/proc/self/stat").map_err(|e| {
        ApproveError::StepUpFailed(format!("failed reading /proc/self/stat for pkcheck: {e}"))
    })?;
    let (_, rest) = stat.rsplit_once(')').ok_or_else(|| {
        ApproveError::StepUpFailed("malformed /proc/self/stat for pkcheck".to_owned())
    })?;
    let start_time = rest.split_whitespace().nth(19).ok_or_else(|| {
        ApproveError::StepUpFailed("missing process start time in /proc/self/stat".to_owned())
    })?;
    let uid = grdr_peer_os::unix_peer::current_effective_ids()
        .map(|ids| ids.0)
        .ok_or_else(|| {
            ApproveError::StepUpFailed("unable to resolve effective uid for pkcheck".to_owned())
        })?;
    Ok(format!("{},{start_time},{uid}", std::process::id()))
}

#[cfg(target_os = "linux")]
fn verify_g1_biometric(
    _bound_reason: &str,
    challenge_nonce: &str,
    action_digest: &str,
) -> Result<StepUpEvidence, ApproveError> {
    ensure_wayland_session()?;
    let process_arg = linux_pkcheck_process_arg()?;
    let pkcheck_bin =
        resolve_pinned_posix_binary(&["/usr/bin/pkcheck", "/bin/pkcheck"], "pkcheck")?;
    let out = Command::new(pkcheck_bin)
        .args([
            "--action-id",
            "org.guardrails.adr.approve",
            "--process",
            &process_arg,
            "--allow-user-interaction",
        ])
        .output()
        .map_err(|e| ApproveError::StepUpFailed(format!("polkit check failed: {e}")))?;
    if out.status.success() {
        Ok(StepUpEvidence {
            grade: RequiredGrade::G1UserPresence,
            method: VerificationMethod::Polkit,
            verified: true,
            verified_at_unix_ms: current_unix_ms(),
            challenge_nonce: challenge_nonce.to_owned(),
            action_digest: action_digest.to_owned(),
        })
    } else {
        Err(ApproveError::StepUpFailed(
            "polkit authorization declined or unavailable".to_owned(),
        ))
    }
}

fn verify_g2_step_up(
    bound_reason: &str,
    _challenge_nonce: &str,
    _action_digest: &str,
) -> Result<StepUpEvidence, ApproveError> {
    #[cfg(windows)]
    {
        Err(ApproveError::StepUpFailed(format!(
            "Windows local G2 requires a separate-principal SYSTEM desktop broker (design/28 section 7); same-user elevation is G1 only ({bound_reason})"
        )))
    }
    #[cfg(target_os = "macos")]
    {
        Err(ApproveError::StepUpFailed(format!(
            "macOS local G2 is not claimed without separate principal because Accessibility TCC allows same-user UI driving ({bound_reason})"
        )))
    }
    #[cfg(target_os = "linux")]
    {
        Err(ApproveError::StepUpFailed(format!(
            "Linux local G2 is not claimed via same-user polkit; separate principal approval required ({bound_reason})"
        )))
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        Err(ApproveError::StepUpFailed(format!(
            "local G2 step-up requires separate principal confirmation ({bound_reason})"
        )))
    }
}
