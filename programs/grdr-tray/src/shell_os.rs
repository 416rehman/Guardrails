// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

#[cfg(feature = "dev")]
use std::path::Path;
use std::path::PathBuf;
#[cfg(any(windows, target_os = "macos"))]
use std::process::Command;

use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
#[cfg(feature = "dev")]
use grdr_strings::MessageKey;
#[cfg(not(target_os = "linux"))]
use grdr_ui_model::NotificationVm;
#[cfg(feature = "dev")]
use grdr_ui_model::{detect_locale, say};
use grdr_wire::peer_auth::Profile;
#[cfg(feature = "dev")]
use serde::Serialize;

#[cfg(target_os = "linux")]
pub(crate) use crate::linux_notifications::notify_once as dispatch_os_notification;

use crate::ipc::TrayError;
#[cfg(feature = "dev")]
use crate::shell::TrayMenuEntry;
use crate::shell::{AutostartPlan, AutostartSpec};

#[cfg(windows)]
pub(crate) const MENU_WRAP_FUNCTION: &str = r#"
function Wrap-MenuText([string]$text, $font, [int]$maxWidth) {
  $flags = [System.Windows.Forms.TextFormatFlags]::NoPadding
  $lines = @()
  $line = ''
  foreach ($word in ($text -split '\s+')) {
    $try = if ($line) { "$line $word" } else { $word }
    $w = [System.Windows.Forms.TextRenderer]::MeasureText($try, $font, [System.Drawing.Size]::Empty, $flags).Width
    if ($w -gt $maxWidth -and $line) { $lines += $line; $line = $word } else { $line = $try }
  }
  if ($line) { $lines += $line }
  return ($lines -join "`n")
}
"#;

#[cfg(feature = "dev")]
#[cfg(windows)]
const WINDOWS_TRAY_PREVIEW_BODY: &str = r#"
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
$raw = [System.IO.File]::ReadAllText($env:GRDR_TRAY_PREVIEW_JSON, [System.Text.Encoding]::UTF8)
$p = $raw | ConvertFrom-Json
$f = New-Object System.Windows.Forms.Form
$f.Width = 420
$f.FormBorderStyle = 'FixedToolWindow'
$f.Text = [string]$p.title
$f.BackColor = [System.Drawing.Color]::FromArgb(250, 249, 246)
$y = 14
foreach ($item in $p.items) {
  $lbl = New-Object System.Windows.Forms.Label
  if ($item.style -eq 'header') {
    $lbl.ForeColor = [System.Drawing.Color]::FromArgb(15, 23, 42)
    $lbl.Font = New-Object System.Drawing.Font('Segoe UI', 9.2, [System.Drawing.FontStyle]::Bold)
    $h = 38
  } elseif ($item.style -eq 'enabled') {
    $lbl.ForeColor = [System.Drawing.Color]::FromArgb(30, 41, 59)
    $lbl.Font = New-Object System.Drawing.Font('Segoe UI', 9.2)
    $h = 26
  } else {
    $lbl.ForeColor = [System.Drawing.Color]::FromArgb(148, 163, 184)
    $lbl.Font = New-Object System.Drawing.Font('Segoe UI', 9.2)
    $h = 24
  }
  $wrapped = Wrap-MenuText ([string]$item.label) $lbl.Font ([int]$env:GRDR_TRAY_WRAP_PX)
  $lbl.Text = $wrapped
  $textH = [System.Windows.Forms.TextRenderer]::MeasureText($wrapped, $lbl.Font).Height
  $h = [Math]::Max($h, $textH + 8)
  $lbl.AccessibleName = [string]$item.label
  $lbl.SetBounds(16, $y, 376, $h)
  $f.Controls.Add($lbl)
  $y += $h + 2
  if ($item.divider_after) {
    $sep = New-Object System.Windows.Forms.Label
    $sep.Height = 1
    $sep.BackColor = [System.Drawing.Color]::FromArgb(226, 229, 233)
    $sep.SetBounds(16, $y, 376, 1)
    $f.Controls.Add($sep)
    $y += 7
  }
}
$f.Height = [Math]::Max(320, ($y + 44))
$f.Add_Shown({
  $f.Refresh()
  $bmp = New-Object System.Drawing.Bitmap($f.Width, $f.Height)
  $f.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle(0, 0, $f.Width, $f.Height)))
  $bmp.Save($env:GRDR_TRAY_PNG_OUT, [System.Drawing.Imaging.ImageFormat]::Png)
  $bmp.Dispose()
  $f.Close()
})
[void]$f.ShowDialog()
"#;

#[cfg(windows)]
const WINDOWS_TOAST_SCRIPT: &str = r#"
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
$xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$nodes = $xml.GetElementsByTagName('text')
$nodes[0].InnerText = $env:GRDR_TOAST_TITLE
$nodes[1].InnerText = $env:GRDR_TOAST_BODY
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:GRDR_TOAST_APP).Show($toast)
"#;

#[cfg(feature = "dev")]
#[derive(Serialize)]
struct TrayPreviewItemPayload {
    label: String,
    style: &'static str,
    divider_after: bool,
}

#[cfg(feature = "dev")]
#[derive(Serialize)]
struct TrayPreviewPayload {
    title: String,
    items: Vec<TrayPreviewItemPayload>,
}

#[cfg(feature = "dev")]
#[cfg(windows)]
struct PrivateJsonCleanup(PathBuf);

#[cfg(feature = "dev")]
#[cfg(windows)]
impl Drop for PrivateJsonCleanup {
    fn drop(&mut self) {
        if let Err(err) = std::fs::remove_file(&self.0)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!(
                "GRDR-TRAY-0002: failed removing temp tray file {}: {err}",
                self.0.display()
            );
        }
    }
}

pub(crate) fn resolve_sibling_binary(name: &str, profile: Profile) -> Result<PathBuf, TrayError> {
    let exe = std::env::current_exe()
        .map_err(|e| TrayError::DaemonIpc(format!("failed locating current executable: {e}")))?;
    let parent = exe
        .parent()
        .ok_or_else(|| TrayError::DaemonIpc("missing executable parent directory".to_owned()))?;
    let file_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let candidate = parent.join(file_name);
    let file =
        open_nofollow_file(&candidate, OpenNofollowAccess::ReadOnly, 0o600).map_err(|e| {
            TrayError::DaemonIpc(format!(
                "trusted sibling binary `{}` unavailable: {e}",
                candidate.display()
            ))
        })?;
    verify_open_file_trust(&file, profile == Profile::Protected).map_err(|e| {
        TrayError::DaemonIpc(format!(
            "sibling binary `{}` failed trust check: {e}",
            candidate.display()
        ))
    })?;
    Ok(candidate)
}

#[cfg(windows)]
pub(crate) fn windows_powershell_exe() -> Result<PathBuf, TrayError> {
    grdr_peer_os::trusted_windows_powershell()
        .map_err(|e| TrayError::DaemonIpc(format!("trusted Windows PowerShell unavailable: {e}")))
}

#[cfg(feature = "dev")]
#[cfg(windows)]
pub fn render_tray_preview_png(menu: &[TrayMenuEntry], png_out: &Path) -> Result<(), TrayError> {
    use std::io::Write;
    let payload = TrayPreviewPayload {
        title: say(detect_locale(), MessageKey::TrayTitle, &[]),
        items: menu
            .iter()
            .enumerate()
            .map(|(idx, item)| TrayPreviewItemPayload {
                label: grdr_strings::sanitize_untrusted_text(&item.label),
                style: if idx == 0 {
                    "header"
                } else if item.enabled {
                    "enabled"
                } else {
                    "disabled"
                },
                divider_after: crate::shell::menu_divider_after(idx, item),
            })
            .collect(),
    };
    let dir = private_tray_tmp_dir()?;
    let mut nonce = [0u8; 16];
    grdr_wire::fill_random_bytes(&mut nonce)
        .map_err(|e| TrayError::DaemonIpc(format!("nonce rng failed: {e}")))?;
    let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let json_path = dir.join(format!("tray-preview-{}-{hex}.json", std::process::id()));
    let bytes = serde_json::to_vec(&payload)
        .map_err(|e| TrayError::DaemonIpc(format!("serialize tray preview: {e}")))?;
    let mut file = open_nofollow_file(&json_path, OpenNofollowAccess::ReadWriteCreate, 0o600)
        .map_err(|e| TrayError::DaemonIpc(format!("open tray preview json: {e}")))?;
    file.write_all(&bytes)
        .map_err(|e| TrayError::DaemonIpc(format!("write tray preview json: {e}")))?;
    drop(file);
    let cleanup = PrivateJsonCleanup(json_path.clone());

    let wrap_px = grdr_wire::limits::embedded_limits()
        .map_err(|e| TrayError::DaemonIpc(format!("embedded limits unavailable: {e}")))?
        .tray_menu_wrap_px;
    let ps = windows_powershell_exe()?;
    let encoded = encode_utf16le_base64(&[MENU_WRAP_FUNCTION, WINDOWS_TRAY_PREVIEW_BODY].concat());
    let out = Command::new(ps)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-STA",
            "-EncodedCommand",
            &encoded,
        ])
        .env("GRDR_TRAY_PREVIEW_JSON", &json_path)
        .env("GRDR_TRAY_PNG_OUT", png_out)
        .env("GRDR_TRAY_WRAP_PX", wrap_px.to_string())
        .output()
        .map_err(|e| TrayError::DaemonIpc(format!("render tray preview failed: {e}")))?;
    drop(cleanup);
    if !out.status.success() {
        return Err(TrayError::DaemonIpc(format!(
            "tray preview failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(feature = "dev")]
#[cfg(not(windows))]
pub fn render_tray_preview_png(_menu: &[TrayMenuEntry], _png_out: &Path) -> Result<(), TrayError> {
    Ok(())
}

#[must_use]
pub fn escape_plist_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

#[must_use]
pub fn escape_desktop_exec(raw: &str) -> String {
    let mut quoted = String::with_capacity(raw.len().saturating_add(4));
    quoted.push('"');
    for ch in raw.chars() {
        match ch {
            '"' | '`' | '$' | '\\' => {
                quoted.push('\\');
                quoted.push(ch);
            }
            '%' => quoted.push_str("%%"),
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    quoted
}

pub fn autostart_spec_for_platform(
    binary_path: &str,
    os_target: &str,
) -> Result<AutostartSpec, TrayError> {
    if binary_path.trim().is_empty() || binary_path.chars().any(char::is_control) {
        return Err(TrayError::InvalidDeepLink(
            "autostart binary path must be non-empty without control characters".to_owned(),
        ));
    }
    let brand = crate::brand::tray_brand()?;
    match os_target {
        "macos" => {
            let label = escape_plist_xml(&brand.os_identity.macos_agent_label);
            let escaped = escape_plist_xml(binary_path);
            Ok(AutostartSpec {
                os_target: "macos-launch-agent".to_owned(),
                path_hint: format!(
                    "~/Library/LaunchAgents/{}.plist",
                    brand.os_identity.macos_agent_label
                ),
                payload: format!(
                    "<plist version=\"1.0\"><dict><key>Label</key><string>{label}</string><key>ProgramArguments</key><array><string>{escaped}</string><string>--run-mode</string><string>watch</string></array><key>RunAtLoad</key><true/></dict></plist>"
                ),
            })
        }
        "linux" => {
            let escaped = escape_desktop_exec(binary_path);
            Ok(AutostartSpec {
                os_target: "xdg-autostart".to_owned(),
                path_hint: format!(
                    "~/.config/autostart/{}-tray.desktop",
                    brand.identity.namespace
                ),
                payload: format!(
                    "[Desktop Entry]\nType=Application\nName={} Tray\nExec={escaped} --run-mode watch\nX-GNOME-Autostart-enabled=true\n",
                    brand.identity.product_name
                ),
            })
        }
        "windows" => {
            if binary_path.contains('"') {
                return Err(TrayError::InvalidDeepLink(
                    "autostart binary path must not contain quotes on Windows".to_owned(),
                ));
            }
            Ok(AutostartSpec {
                os_target: "windows-run-key".to_owned(),
                path_hint: format!(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\{}Tray",
                    brand.identity.short_name
                ),
                payload: format!("\"{binary_path}\" --run-mode watch"),
            })
        }
        other => Err(TrayError::InvalidDeepLink(format!(
            "unsupported autostart target `{other}`"
        ))),
    }
}

const fn current_os_target() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        "windows"
    }
}

pub fn autostart_spec(binary_path: &str) -> Result<AutostartSpec, TrayError> {
    autostart_spec_for_platform(binary_path, current_os_target())
}

/// The autostart of `os_target`: the package's startup task when the tray runs with verified
/// brand package identity on Windows, else the tray's own entry.
pub fn autostart_plan(
    binary_path: &str,
    os_target: &str,
    package_full_name: Option<&str>,
) -> Result<AutostartPlan, TrayError> {
    match package_full_name {
        Some(name)
            if os_target == "windows"
                && grdr_wire::install_descriptor::has_verified_brand_package_identity(Some(
                    name,
                )) =>
        {
            Ok(AutostartPlan::Package {
                package_full_name: name.to_owned(),
            })
        }
        _ => autostart_spec_for_platform(binary_path, os_target).map(AutostartPlan::Tray),
    }
}

/// [`autostart_plan`] for this machine and this process's package identity.
pub fn current_autostart_plan(binary_path: &str) -> Result<AutostartPlan, TrayError> {
    autostart_plan(
        binary_path,
        current_os_target(),
        grdr_peer_os::win_package::current_package_full_name().as_deref(),
    )
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn dispatch_os_notification(notice: &NotificationVm) -> Result<(), TrayError> {
    let title = format!("{} ({})", grdr_strings::BRAND_SHORT_NAME, notice.count);
    let body = format!(
        "{} (ref {})",
        grdr_strings::sanitize_untrusted_text(&notice.title),
        grdr_strings::sanitize_untrusted_text(&notice.reference)
    );
    #[cfg(windows)]
    {
        let ps = windows_powershell_exe()?;
        let encoded = encode_utf16le_base64(WINDOWS_TOAST_SCRIPT);
        let out = Command::new(ps)
            .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
            .env("GRDR_TOAST_APP", grdr_strings::BRAND_NAME)
            .env("GRDR_TOAST_TITLE", &title)
            .env("GRDR_TOAST_BODY", &body)
            .output()
            .map_err(|e| TrayError::DaemonIpc(format!("toast launch failed: {e}")))?;
        if !out.status.success() {
            return Err(TrayError::DaemonIpc(format!(
                "toast delivery failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    }
    #[cfg(target_os = "macos")]
    {
        let osascript = grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/osascript"])
            .ok_or_else(|| {
                TrayError::DaemonIpc("pinned trusted osascript unavailable".to_owned())
            })?;
        let out = Command::new(osascript)
            .args([
                "-e",
                "on run argv",
                "-e",
                "display notification (item 2 of argv) with title (item 1 of argv)",
                "-e",
                "end run",
                "--",
                &title,
                &body,
            ])
            .output()
            .map_err(|e| TrayError::DaemonIpc(format!("osascript notification failed: {e}")))?;
        if !out.status.success() {
            return Err(TrayError::DaemonIpc(format!(
                "macOS notification failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    }
    Ok(())
}

#[cfg(feature = "dev")]
#[cfg(windows)]
fn private_tray_tmp_dir() -> Result<PathBuf, TrayError> {
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| {
            TrayError::DaemonIpc("missing LOCALAPPDATA/USERPROFILE for tray temp dir".to_owned())
        })?;
    let dir = base
        .join(&crate::brand::tray_brand()?.identity.short_name)
        .join("tray-tmp");
    grdr_peer_os::fs_open::create_private_dir_all(&dir)
        .map_err(|e| TrayError::DaemonIpc(format!("failed creating private tray dir: {e}")))?;
    Ok(dir)
}

#[cfg(windows)]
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
