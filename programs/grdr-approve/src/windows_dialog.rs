// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use grdr_model::InstallProfile;
use grdr_peer_os::fs_open::{OpenNofollowAccess, create_private_dir_all, open_nofollow_file};
use grdr_strings::{MessageKey, sanitize_untrusted_text};
use grdr_ui_model::{ApprovalChoice, format_duration, say};
use grdr_wire::limits::{EmbeddedLimits, embedded_limits};
use serde::Serialize;

use crate::dialog_tokens::DialogTheme;
use crate::error::ApproveError;
use crate::os_surface::TimeLockOutcome;
use crate::prompt::{
    CanonicalApprovalPrompt, ValueSize, delay_seconds, prompt_notices, prompt_rows,
};

const ELLIPSIS: &str = "\u{2026}";

const DIALOG_HELPERS: &str = r##"
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class GrdrWin32 { [DllImport("user32.dll")] public static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity); }'
[System.Windows.Forms.Application]::EnableVisualStyles()
$raw = [System.IO.File]::ReadAllText($env:GRDR_APPROVE_PAYLOAD_PATH, [System.Text.Encoding]::UTF8)
$p = $raw | ConvertFrom-Json
function C([string]$hex) { [System.Drawing.ColorTranslator]::FromHtml($hex) }
$baseFont = [System.Drawing.SystemFonts]::MessageBoxFont
$boldFont = New-Object System.Drawing.Font($baseFont, [System.Drawing.FontStyle]::Bold)
$headFont = New-Object System.Drawing.Font($baseFont.FontFamily, ($baseFont.Size + $p.theme.heading_extra_pt), [System.Drawing.FontStyle]::Bold)
$gap = [int]$p.theme.gap
$pad = [int]$p.theme.pad
$contentWidth = [int]$p.theme.content_width
function New-Form([string]$title) {
  $f = New-Object System.Windows.Forms.Form
  $f.Text = $title
  $f.StartPosition = 'CenterScreen'
  $f.FormBorderStyle = 'FixedDialog'
  $f.MaximizeBox = $false
  $f.MinimizeBox = $false
  $f.AutoSize = $true
  $f.AutoSizeMode = 'GrowAndShrink'
  $f.Padding = New-Object System.Windows.Forms.Padding($pad)
  $f.BackColor = C $p.theme.canvas
  $f.Font = $baseFont
  if ($p.rtl) { $f.RightToLeft = 'Yes'; $f.RightToLeftLayout = $true }
  return $f
}
function New-Text([string]$text, $color, $font, [int]$width) {
  $l = New-Object System.Windows.Forms.Label
  $l.AutoSize = $true
  $l.MaximumSize = New-Object System.Drawing.Size($width, 0)
  $l.Text = $text
  $l.ForeColor = C $color
  if ($font) { $l.Font = $font }
  $l.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, $gap)
  return $l
}
function New-Stack() {
  $t = New-Object System.Windows.Forms.TableLayoutPanel
  $t.ColumnCount = 1
  $t.AutoSize = $true
  $t.AutoSizeMode = 'GrowAndShrink'
  $t.Dock = 'Fill'
  return $t
}
function Protect-Window($form) {
  $ok = [GrdrWin32]::SetWindowDisplayAffinity($form.Handle, 0x00000011)
#dev:  if (-not $ok -and $env:GRDR_APPROVE_PNG_OUT) { return $true }
  if (-not $ok) {
    [Console]::Error.WriteLine('GRDR-APRV-0001: SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) returned false')
    return -not [bool]$p.require_affinity
  }
  return $true
}
#dev:function Save-Snapshot($form) {
#dev:  $form.Refresh()
#dev:  $bmp = New-Object System.Drawing.Bitmap($form.Width, $form.Height)
#dev:  $form.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle(0, 0, $form.Width, $form.Height)))
#dev:  $bmp.Save($env:GRDR_APPROVE_PNG_OUT, [System.Drawing.Imaging.ImageFormat]::Png)
#dev:  $bmp.Dispose()
#dev:}
"##;

const APPROVAL_BODY: &str = r##"
$form = New-Form ([string]$p.title)
$form.TopMost = [bool]$p.require_topmost
$stack = New-Stack
$form.Controls.Add($stack)
$stack.Controls.Add((New-Text ([string]$p.heading) $p.theme.ink_primary $headFont $contentWidth))
foreach ($n in $p.notices) {
  $w = New-Text ([string]$n) $p.theme.ink_primary $null $contentWidth
  $w.BackColor = C $p.theme.recessed
  $w.Padding = New-Object System.Windows.Forms.Padding($gap)
  $stack.Controls.Add($w)
}
$grid = New-Object System.Windows.Forms.TableLayoutPanel
$grid.ColumnCount = 2
$grid.AutoSize = $true
$grid.AutoSizeMode = 'GrowAndShrink'
$labelWidth = [int]$p.theme.label_width
$valueWidth = $contentWidth - $labelWidth
function Show-Full([string]$text) {
  $script:full = New-Form ([string]$p.title)
  $script:full.TopMost = $form.TopMost
  $box = New-Object System.Windows.Forms.TextBox
  $box.Multiline = $true
  $box.ReadOnly = $true
  $box.ScrollBars = 'Vertical'
  $box.WordWrap = $true
  $box.Text = $text
  $box.Size = New-Object System.Drawing.Size($contentWidth, [int]($contentWidth / 2))
  $box.BackColor = C $p.theme.recessed
  $box.ForeColor = C $p.theme.ink_primary
  $close = New-Object System.Windows.Forms.Button
  $close.Text = [string]$p.close_text
  $close.AutoSize = $true
  $close.Add_Click({ $script:full.Close() })
  $script:full.CancelButton = $close
  $s = New-Stack
  $s.Controls.Add($box)
  $s.Controls.Add($close)
  $script:full.Controls.Add($s)
  [void]$script:full.ShowDialog($form)
}
foreach ($r in $p.rows) {
  $lab = New-Text ([string]$r.label) $p.theme.ink_muted $boldFont $labelWidth
  $cell = New-Object System.Windows.Forms.FlowLayoutPanel
  $cell.FlowDirection = 'TopDown'
  $cell.WrapContents = $false
  $cell.AutoSize = $true
  $cell.AutoSizeMode = 'GrowAndShrink'
  $cell.Margin = New-Object System.Windows.Forms.Padding(0)
  $cell.Controls.Add((New-Text ([string]$r.preview) $p.theme.ink_primary $null $valueWidth))
  if ($r.truncated) {
    $link = New-Object System.Windows.Forms.LinkLabel
    $link.AutoSize = $true
    $link.Text = [string]$p.show_full_text
    $link.Tag = [string]$r.full
    $link.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, $gap)
    $link.Add_LinkClicked({ param($s, $e) Show-Full ([string]$s.Tag) })
    $cell.Controls.Add($link)
  }
  [void]$grid.Controls.Add($lab)
  [void]$grid.Controls.Add($cell)
}
$stack.Controls.Add($grid)
$hint = New-Text '' $p.theme.ink_muted $null $contentWidth
$stack.Controls.Add($hint)
$buttons = New-Object System.Windows.Forms.FlowLayoutPanel
$buttons.AutoSize = $true
$buttons.AutoSizeMode = 'GrowAndShrink'
$buttons.WrapContents = $true
$buttons.MaximumSize = New-Object System.Drawing.Size($contentWidth, 0)
$script:choice = 'deny'
$armed = New-Object System.Collections.Generic.List[object]
foreach ($b in $p.buttons) {
  $btn = New-Object System.Windows.Forms.Button
  $btn.Text = [string]$b.text
  $btn.AutoSize = $true
  $btn.AutoSizeMode = 'GrowAndShrink'
  $btn.Tag = [string]$b.id
  $btn.Add_Click({ param($s, $e) $script:choice = [string]$s.Tag; $form.Close() })
  if ($b.id -eq 'deny') { $form.CancelButton = $btn; $form.AcceptButton = $btn } else { $btn.Enabled = $false; $armed.Add($btn) }
  $buttons.Controls.Add($btn)
}
$stack.Controls.Add($buttons)
$hint.Text = ([string]$p.arming_hint)
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = [Math]::Max(1, [int]$p.arm_delay_ms)
$timer.Add_Tick({
  $timer.Stop()
  foreach ($a in $armed) { $a.Enabled = $true }
  $hint.Text = ([string]$p.ready_hint)
})
$timer.Start()
$form.Add_Shown({
  if (-not (Protect-Window $form)) { $script:choice = 'deny'; $form.Close(); return }
#dev:  if ($env:GRDR_APPROVE_PNG_OUT) { Save-Snapshot $form; $script:choice = 'deny'; $form.Close() }
})
[void]$form.ShowDialog()
Write-Output $script:choice
"##;

const TIME_LOCK_BODY: &str = r##"
$form = New-Form ([string]$p.title)
$form.TopMost = [bool]$p.require_topmost
$stack = New-Stack
$form.Controls.Add($stack)
$stack.Controls.Add((New-Text ([string]$p.heading) $p.theme.ink_primary $headFont $contentWidth))
$count = New-Text '' $p.theme.ink_primary $null $contentWidth
$stack.Controls.Add($count)
$cancel = New-Object System.Windows.Forms.Button
$cancel.Text = [string]$p.cancel_text
$cancel.AutoSize = $true
$script:outcome = 'cancelled'
$cancel.Add_Click({ $script:outcome = 'cancelled'; $form.Close() })
$form.CancelButton = $cancel
$form.AcceptButton = $cancel
$stack.Controls.Add($cancel)
$script:remaining = [int]$p.seconds
function Clock-Text([int]$r) { return ('{0:00}:{1:00}' -f [int][math]::Floor($r / 60), ($r % 60)) }
$count.Text = ([string]$p.counting_template).Replace('{clock}', (Clock-Text $script:remaining))
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = [int]$p.tick_ms
$timer.Add_Tick({
  $script:remaining = $script:remaining - 1
  if ($script:remaining -le 0) { $timer.Stop(); $script:outcome = 'elapsed'; $form.Close(); return }
  $count.Text = ([string]$p.counting_template).Replace('{clock}', (Clock-Text $script:remaining))
})
$timer.Start()
$form.Add_Shown({ if (-not (Protect-Window $form)) { $script:outcome = 'cancelled'; $form.Close() } })
[void]$form.ShowDialog()
Write-Output $script:outcome
"##;

const TICK_MS: u64 = 1_000;

#[derive(Serialize)]
struct DialogRow {
    label: String,
    preview: String,
    full: String,
    truncated: bool,
}

#[derive(Serialize)]
struct DialogButton {
    id: &'static str,
    text: String,
}

#[derive(Serialize)]
struct DialogPayload {
    title: String,
    heading: String,
    rtl: bool,
    notices: Vec<String>,
    rows: Vec<DialogRow>,
    buttons: Vec<DialogButton>,
    arming_hint: String,
    ready_hint: String,
    show_full_text: String,
    close_text: String,
    arm_delay_ms: u64,
    require_topmost: bool,
    require_affinity: bool,
    theme: DialogTheme,
}

#[derive(Serialize)]
struct TimeLockPayload {
    title: String,
    heading: String,
    rtl: bool,
    counting_template: String,
    cancel_text: String,
    seconds: u64,
    tick_ms: u64,
    require_topmost: bool,
    require_affinity: bool,
    theme: DialogTheme,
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

/// Lines marked `#dev:` belong to the screenshot helper; they run only in a `dev` build.
fn dev_lines(script: &str) -> String {
    script
        .lines()
        .filter_map(|line| match line.strip_prefix("#dev:") {
            Some(code) => cfg!(feature = "dev").then_some(code),
            None => Some(line),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn run_script(
    body: &str,
    payload: &impl Serialize,
    capture_png: Option<&Path>,
) -> Result<String, ApproveError> {
    let cleanup = write_private_payload_json(payload)?;
    let ps = crate::os_presence::windows_powershell_exe()?;
    let encoded = encode_utf16le_base64(&dev_lines(&[DIALOG_HELPERS, body].concat()));
    let mut cmd = Command::new(ps);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-STA",
        "-EncodedCommand",
        &encoded,
    ])
    .env("GRDR_APPROVE_PAYLOAD_PATH", &cleanup.0);
    cmd.env_remove("GRDR_APPROVE_PNG_OUT");
    #[cfg(feature = "dev")]
    if let Some(path) = capture_png {
        cmd.env("GRDR_APPROVE_PNG_OUT", path);
    }
    #[cfg(not(feature = "dev"))]
    let _ = capture_png;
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
    Ok(String::from_utf8_lossy(&out.stdout)
        .trim()
        .to_ascii_lowercase())
}

pub(crate) fn present_windows_dialog(
    prompt: &CanonicalApprovalPrompt,
    capture_png: Option<&Path>,
) -> Result<ApprovalChoice, ApproveError> {
    let limits = embedded_limits()
        .map_err(|e| ApproveError::DeniedOrInvalid(format!("embedded limits unavailable: {e}")))?;
    let payload = build_dialog_payload(prompt, &limits, capture_png.is_none())?;
    let choice = run_script(APPROVAL_BODY, &payload, capture_png)?;
    Ok(match choice.as_str() {
        "allow_once" => ApprovalChoice::AllowOnce,
        "allow_session" => ApprovalChoice::AllowSession,
        "allow_hour" => ApprovalChoice::AllowOneHour,
        _ => ApprovalChoice::Deny,
    })
}

pub(crate) fn present_time_lock(
    prompt: &CanonicalApprovalPrompt,
    seconds: u64,
) -> Result<TimeLockOutcome, ApproveError> {
    let payload = TimeLockPayload {
        title: say(prompt.locale, MessageKey::ApproveDialogTitle, &[]),
        heading: say(prompt.locale, MessageKey::ApproveTimeLockTitle, &[]),
        rtl: prompt.locale.direction() == "rtl",
        counting_template: say(prompt.locale, MessageKey::ApproveTimeLockCounting, &[]),
        cancel_text: say(prompt.locale, MessageKey::ApproveTimeLockCancel, &[]),
        seconds,
        tick_ms: TICK_MS,
        require_topmost: true,
        require_affinity: prompt.install_profile == InstallProfile::Protected,
        theme: DialogTheme::load()?,
    };
    let outcome = run_script(TIME_LOCK_BODY, &payload, None)?;
    Ok(if outcome == "elapsed" {
        TimeLockOutcome::Elapsed
    } else {
        TimeLockOutcome::Cancelled
    })
}

fn limit_for(size: ValueSize, limits: &EmbeddedLimits) -> usize {
    let raw = match size {
        ValueSize::Short => limits.dialog_short_max_chars,
        ValueSize::Medium => limits.dialog_medium_max_chars,
        ValueSize::Long => limits.dialog_long_max_chars,
    };
    usize::try_from(raw).unwrap_or(usize::MAX)
}

fn preview_of(value: &str, max_chars: usize) -> (String, bool) {
    let clean = sanitize_untrusted_text(value);
    if clean.chars().count() <= max_chars {
        return (clean, false);
    }
    let kept: String = clean.chars().take(max_chars).collect();
    (format!("{kept}{ELLIPSIS}"), true)
}

fn build_dialog_payload(
    prompt: &CanonicalApprovalPrompt,
    limits: &EmbeddedLimits,
    require_topmost: bool,
) -> Result<DialogPayload, ApproveError> {
    let l = prompt.locale;
    let rows = prompt_rows(prompt)
        .into_iter()
        .map(|row| {
            let (preview, truncated) = preview_of(&row.value, limit_for(row.size, limits));
            DialogRow {
                label: row.label,
                preview,
                full: sanitize_untrusted_text(&row.value),
                truncated,
            }
        })
        .collect();
    let buttons = prompt
        .buttons
        .iter()
        .map(|button| DialogButton {
            id: match button.choice {
                ApprovalChoice::Deny => "deny",
                ApprovalChoice::AllowOnce => "allow_once",
                ApprovalChoice::AllowSession => "allow_session",
                ApprovalChoice::AllowOneHour => "allow_hour",
            },
            text: button.label.clone(),
        })
        .collect();
    let arm_duration = format_duration(l, delay_seconds(prompt.arm_delay_ms));
    Ok(DialogPayload {
        title: say(l, MessageKey::ApproveDialogTitle, &[]),
        heading: prompt.heading.clone(),
        rtl: l.direction() == "rtl",
        notices: prompt_notices(prompt),
        rows,
        buttons,
        arming_hint: say(
            l,
            MessageKey::ApproveHintArming,
            &[("duration", &arm_duration)],
        ),
        ready_hint: say(l, MessageKey::ApproveHintReady, &[]),
        show_full_text: say(l, MessageKey::ApproveButtonShowFull, &[]),
        close_text: say(l, MessageKey::ApproveButtonClose, &[]),
        arm_delay_ms: prompt.arm_delay_ms.max(1),
        require_topmost,
        require_affinity: prompt.install_profile == InstallProfile::Protected,
        theme: DialogTheme::load()?,
    })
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
    let dir = base
        .join(grdr_strings::BRAND_SHORT_NAME)
        .join("approve-tmp");
    create_private_dir_all(&dir).map_err(|e| {
        ApproveError::DeniedOrInvalid(format!("failed creating private approval dir: {e}"))
    })?;
    Ok(dir)
}

fn write_private_payload_json(
    payload: &impl Serialize,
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
