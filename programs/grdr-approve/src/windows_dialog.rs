// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use grdr_model::InstallProfile;
use grdr_peer_os::fs_open::{OpenNofollowAccess, create_private_dir_all, open_nofollow_file};
use grdr_strings::sanitize_untrusted_text;
use grdr_ui_model::ApprovalChoice;
use serde::Serialize;

use crate::error::ApproveError;
use crate::prompt::CanonicalApprovalPrompt;

const WINDOWS_DIALOG_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class GrdrWin32 { [DllImport("user32.dll")] public static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity); }'
[System.Windows.Forms.Application]::EnableVisualStyles()
$raw = [System.IO.File]::ReadAllText($env:GRDR_APPROVE_PAYLOAD_PATH, [System.Text.Encoding]::UTF8)
$p = $raw | ConvertFrom-Json
$form = New-Object System.Windows.Forms.Form
$form.Text = 'Guardrails Approval'
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.MinimizeBox = $false
$form.TopMost = [bool]$p.require_topmost
$form.BackColor = [System.Drawing.Color]::FromArgb(250, 249, 246)
$title = New-Object System.Windows.Forms.Label
$title.Text = [string]$p.heading
$title.Font = New-Object System.Drawing.Font('Segoe UI', 12, [System.Drawing.FontStyle]::Bold)
$title.ForeColor = [System.Drawing.Color]::FromArgb(24, 24, 27)
$title.SetBounds(20, 16, 524, 28)
$form.Controls.Add($title)
$meta = New-Object System.Windows.Forms.Label
$meta.Text = ('Caller: ' + $p.who + '   |   Action: ' + $p.action_class + '   |   Check: ' + $p.rule_id)
$meta.Font = New-Object System.Drawing.Font('Segoe UI', 9)
$meta.ForeColor = [System.Drawing.Color]::FromArgb(82, 82, 91)
$meta.SetBounds(20, 46, 524, 20)
$form.Controls.Add($meta)
$y = 74
if ($p.control_chars_warning) {
  $warn = New-Object System.Windows.Forms.Label
  $warn.Text = [string]$p.control_chars_warning
  $warn.BackColor = [System.Drawing.Color]::FromArgb(254, 243, 199)
  $warn.ForeColor = [System.Drawing.Color]::FromArgb(146, 64, 14)
  $warn.Font = New-Object System.Drawing.Font('Segoe UI', 8.5, [System.Drawing.FontStyle]::Bold)
  $warn.Padding = New-Object System.Windows.Forms.Padding(8, 4, 8, 4)
  $warn.SetBounds(20, $y, 524, 26)
  $form.Controls.Add($warn)
  $y += 34
}
$box = New-Object System.Windows.Forms.TextBox
$box.Multiline = $true
$box.ReadOnly = $true
$box.BorderStyle = 'FixedSingle'
$box.Font = New-Object System.Drawing.Font('Consolas', 9.5)
$box.BackColor = [System.Drawing.Color]::FromArgb(242, 240, 234)
$box.ForeColor = [System.Drawing.Color]::FromArgb(24, 24, 27)
$box.Text = [string]$p.what
$box.SelectionLength = 0
$box.SelectionStart = 0
$box.SetBounds(20, $y, 524, 58)
$form.Controls.Add($box)
$y += 68
$lines = New-Object System.Collections.Generic.List[string]
$lines.Add(('Why: ' + [string]$p.why))
if ($p.target_pattern) { $lines.Add(('Scope: ' + [string]$p.target_pattern)) }
if ($p.what_is_new) { $lines.Add(('Changes: ' + [string]$p.what_is_new)) }
if ($p.join_details) { $lines.Add([string]$p.join_details) }
if ($p.time_lock_notice) { $lines.Add([string]$p.time_lock_notice) }
$whyLbl = New-Object System.Windows.Forms.Label
$whyLbl.AutoSize = $true
$whyLbl.MaximumSize = New-Object System.Drawing.Size(524, 0)
$whyLbl.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)
$whyLbl.ForeColor = [System.Drawing.Color]::FromArgb(39, 39, 42)
$whyLbl.Text = ($lines -join ([Environment]::NewLine + [Environment]::NewLine))
$whyLbl.Location = New-Object System.Drawing.Point(20, $y)
$form.Controls.Add($whyLbl)
$pref = $whyLbl.GetPreferredSize((New-Object System.Drawing.Size(524, 0)))
$nextY = $y + $pref.Height + 14
$armHint = New-Object System.Windows.Forms.Label
$armHint.ForeColor = [System.Drawing.Color]::FromArgb(100, 116, 139)
$armHint.Font = New-Object System.Drawing.Font('Segoe UI', 8.5)
$armHint.Text = 'Deny is selected by default. Allow options arm after ' + [math]::Round([double]$p.arm_delay_ms / 1000.0, 1) + 's.'
$armHint.SetBounds(20, $nextY, 524, 20)
$form.Controls.Add($armHint)
$btnY = $nextY + 26
$script:choice = 'deny'
$deny = New-Object System.Windows.Forms.Button
$deny.Text = 'Deny'
$deny.SetBounds(20, $btnY, 84, 34)
$deny.Add_Click({ $script:choice = 'deny'; $form.Close() })
$form.CancelButton = $deny
$form.AcceptButton = $deny
$form.Controls.Add($deny)
$once = New-Object System.Windows.Forms.Button
$once.Text = 'Allow once'
$once.Enabled = $false
$once.SetBounds(114, $btnY, 106, 34)
$once.Add_Click({ $script:choice = 'once'; $form.Close() })
$form.Controls.Add($once)
$sess = New-Object System.Windows.Forms.Button
$sess.Text = 'Allow for this session'
$sess.Enabled = $false
$sess.Visible = ($p.allowed_scopes -contains 'session')
$sess.SetBounds(230, $btnY, 158, 34)
$sess.Add_Click({ $script:choice = 'session'; $form.Close() })
$form.Controls.Add($sess)
$hour = New-Object System.Windows.Forms.Button
$hour.Text = 'Allow for one hour'
$hour.Enabled = $false
$hour.Visible = ($p.allowed_scopes -contains 'hour')
$hour.SetBounds(398, $btnY, 146, 34)
$hour.Add_Click({ $script:choice = 'hour'; $form.Close() })
$form.Controls.Add($hour)
$form.ClientSize = New-Object System.Drawing.Size(564, ($btnY + 52))
$deny.Select()
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = [Math]::Max(1, [int]$p.arm_delay_ms)
$timer.Add_Tick({
  $timer.Stop()
  $once.Enabled = $true
  $sess.Enabled = $true
  $hour.Enabled = $true
  $armHint.Text = 'Allow choices ready. OS confirmation runs if selected.'
})
$timer.Start()
$form.Add_Shown({
  $affOk = [GrdrWin32]::SetWindowDisplayAffinity($form.Handle, 0x00000011)
  if (-not $affOk -and -not $env:GRDR_APPROVE_PNG_OUT) {
    [Console]::Error.WriteLine('GRDR-APRV-0001: SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) returned false')
    if ([bool]$p.require_affinity) {
      $script:choice = 'deny'
      $form.Close()
      return
    }
  }
  if ($env:GRDR_APPROVE_PNG_OUT) {
    $form.Refresh()
    $bmp = New-Object System.Drawing.Bitmap($form.Width, $form.Height)
    $form.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle(0, 0, $form.Width, $form.Height)))
    $bmp.Save($env:GRDR_APPROVE_PNG_OUT, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    $script:choice = 'deny'
    $form.Close()
  }
})
[void]$form.ShowDialog()
Write-Output $script:choice
"#;

#[derive(Serialize)]
struct WindowsPromptPayload {
    heading: String,
    who: String,
    action_class: String,
    rule_id: String,
    what: String,
    why: String,
    target_pattern: String,
    what_is_new: String,
    control_chars_warning: Option<String>,
    time_lock_notice: Option<String>,
    join_details: Option<String>,
    arm_delay_ms: u64,
    allowed_scopes: Vec<&'static str>,
    require_topmost: bool,
    require_affinity: bool,
}

struct PrivatePayloadCleanup(PathBuf);

impl Drop for PrivatePayloadCleanup {
    fn drop(&mut self) {
        if let Err(err) = std::fs::remove_file(&self.0)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!(
                "GRDR-APRV-0001: failed removing private prompt file {}: {err}",
                self.0.display()
            );
        }
    }
}

pub(crate) fn present_windows_dialog(
    prompt: &CanonicalApprovalPrompt,
    capture_png: Option<&Path>,
) -> Result<ApprovalChoice, ApproveError> {
    let payload = build_windows_payload(prompt, capture_png.is_none());
    let cleanup = write_private_payload_json(&payload)?;
    let ps = crate::os_presence::windows_powershell_exe()?;
    let encoded = encode_utf16le_base64(WINDOWS_DIALOG_SCRIPT);
    let mut cmd = Command::new(ps);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-STA",
        "-EncodedCommand",
        &encoded,
    ])
    .env("GRDR_APPROVE_PAYLOAD_PATH", &cleanup.0);
    if let Some(path) = capture_png {
        cmd.env("GRDR_APPROVE_PNG_OUT", path);
    } else {
        cmd.env_remove("GRDR_APPROVE_PNG_OUT");
    }
    let out = cmd.output().map_err(|e| {
        ApproveError::DeniedOrInvalid(format!("failed launching Windows dialog: {e}"))
    })?;
    drop(cleanup);
    if !out.status.success() {
        return Err(ApproveError::DeniedOrInvalid(format!(
            "Windows dialog failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let choice_str = String::from_utf8_lossy(&out.stdout)
        .trim()
        .to_ascii_lowercase();
    Ok(match choice_str.as_str() {
        "once" => ApprovalChoice::AllowOnce,
        "session" => ApprovalChoice::AllowSession,
        "hour" => ApprovalChoice::AllowOneHour,
        _ => ApprovalChoice::Deny,
    })
}

fn build_windows_payload(
    prompt: &CanonicalApprovalPrompt,
    require_topmost: bool,
) -> WindowsPromptPayload {
    let control_chars_warning = if prompt.control_chars_stripped {
        Some("Hidden directional or control characters were removed from this command.".to_owned())
    } else {
        None
    };
    let time_lock_notice = prompt.widening_time_lock_seconds.map(|secs| {
        format!("Time lock: Standalone widening waits {secs}s before changing local enforcement.")
    });
    let join_details = match (&prompt.join_server_url, &prompt.join_fingerprint) {
        (Some(url), Some(fp)) => Some(format!(
            "Team server: {}   |   Fingerprint: {}",
            truncate_chars(&sanitize_untrusted_text(url), 160),
            truncate_chars(&sanitize_untrusted_text(fp), 96)
        )),
        (Some(url), None) => Some(format!(
            "Team server: {}",
            truncate_chars(&sanitize_untrusted_text(url), 160)
        )),
        _ => None,
    };
    let mut allowed_scopes = Vec::new();
    if prompt.choices.contains(&ApprovalChoice::AllowSession) {
        allowed_scopes.push("session");
    }
    if prompt.choices.contains(&ApprovalChoice::AllowOneHour) {
        allowed_scopes.push("hour");
    }
    WindowsPromptPayload {
        heading: truncate_chars(&sanitize_untrusted_text(&prompt.heading), 160),
        who: truncate_chars(&sanitize_untrusted_text(&prompt.who), 96),
        action_class: truncate_chars(&sanitize_untrusted_text(&prompt.action_class), 64),
        rule_id: truncate_chars(&sanitize_untrusted_text(&prompt.rule_id), 96),
        what: truncate_chars(&sanitize_untrusted_text(&prompt.what), 400),
        why: truncate_chars(&sanitize_untrusted_text(&prompt.why), 280),
        target_pattern: truncate_chars(&sanitize_untrusted_text(&prompt.target_pattern), 180),
        what_is_new: truncate_chars(&sanitize_untrusted_text(&prompt.what_is_new), 200),
        control_chars_warning,
        time_lock_notice,
        join_details,
        arm_delay_ms: prompt.arm_delay_ms.max(1),
        allowed_scopes,
        require_topmost,
        require_affinity: prompt.install_profile == InstallProfile::Protected,
    }
}

fn truncate_chars(raw: &str, max_chars: usize) -> String {
    raw.chars().take(max_chars).collect()
}

fn private_approve_dir() -> Result<PathBuf, ApproveError> {
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| {
            ApproveError::DeniedOrInvalid(
                "missing LOCALAPPDATA/USERPROFILE for private approval payload".to_owned(),
            )
        })?;
    let dir = base.join("Guardrails").join("approve-tmp");
    create_private_dir_all(&dir).map_err(|e| {
        ApproveError::DeniedOrInvalid(format!("failed creating private approval dir: {e}"))
    })?;
    Ok(dir)
}

fn write_private_payload_json(
    payload: &WindowsPromptPayload,
) -> Result<PrivatePayloadCleanup, ApproveError> {
    let dir = private_approve_dir()?;
    let mut nonce = [0u8; 16];
    grdr_wire::fill_random_bytes(&mut nonce).map_err(|e| {
        ApproveError::DeniedOrInvalid(format!("failed generating payload nonce: {e}"))
    })?;
    let hex_nonce: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let path = dir.join(format!("prompt-{}-{hex_nonce}.json", std::process::id()));
    let json = serde_json::to_vec(payload)
        .map_err(|e| ApproveError::DeniedOrInvalid(format!("serialize prompt payload: {e}")))?;
    let mut file = open_nofollow_file(&path, OpenNofollowAccess::ReadWriteCreate, 0o600)
        .map_err(|e| ApproveError::DeniedOrInvalid(format!("open private payload file: {e}")))?;
    file.write_all(&json)
        .map_err(|e| ApproveError::DeniedOrInvalid(format!("write private payload file: {e}")))?;
    Ok(PrivatePayloadCleanup(path))
}

pub(crate) fn encode_utf16le_base64(script: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let triple = (usize::from(b0) << 16) | (usize::from(b1) << 8) | usize::from(b2);
        let i0 = (triple >> 18) & 0x3F;
        let i1 = (triple >> 12) & 0x3F;
        let i2 = (triple >> 6) & 0x3F;
        let i3 = triple & 0x3F;
        out.push(char::from(*TABLE.get(i0).unwrap_or(&b'A')));
        out.push(char::from(*TABLE.get(i1).unwrap_or(&b'A')));
        if chunk.len() > 1 {
            out.push(char::from(*TABLE.get(i2).unwrap_or(&b'A')));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(*TABLE.get(i3).unwrap_or(&b'A')));
        } else {
            out.push('=');
        }
    }
    out
}
