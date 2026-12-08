// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The Windows notification-area icon. A pinned `powershell.exe` child owns the WinForms
//! `NotifyIcon`; this process sends it menu updates as JSON lines and reads clicked item ids back.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use grdr_strings::Locale;
use grdr_ui_model::{DeviceSurfaceState, TrayVm};
use grdr_wire::limits::embedded_limits;
use serde::Serialize;

use crate::ipc::TrayError;
use crate::shell::{TrayMenuEntry, menu_divider_after};
use crate::shell_os::{MENU_WRAP_FUNCTION, encode_utf16le_base64, windows_powershell_exe};

const TOOLTIP_MAX_CHARS: usize = 63;

const TRAY_HOST_BODY: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
$icons = @{
  shield = [System.Drawing.SystemIcons]::Shield
  info = [System.Drawing.SystemIcons]::Information
  warning = [System.Drawing.SystemIcons]::Warning
  error = [System.Drawing.SystemIcons]::Error
}
$ni = New-Object System.Windows.Forms.NotifyIcon
$ni.Icon = $icons['info']
$ni.Text = $env:GRDR_TRAY_TOOLTIP
$menu = New-Object System.Windows.Forms.ContextMenuStrip
$ni.ContextMenuStrip = $menu
$ni.Visible = $true
$queue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
$reader = [powershell]::Create()
[void]$reader.AddScript({
  param($q)
  while ($null -ne ($l = [Console]::In.ReadLine())) { $q.Enqueue($l) }
  $q.Enqueue('{"quit":true}')
}).AddArgument($queue)
[void]$reader.BeginInvoke()
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = [int]$env:GRDR_TRAY_TIMER_MS
$timer.Add_Tick({
  $line = $null
  while ($queue.TryDequeue([ref]$line)) {
    $u = $line | ConvertFrom-Json
    if ($u.quit) {
      $ni.Visible = $false
      $ni.Dispose()
      [System.Windows.Forms.Application]::Exit()
      return
    }
    $ni.Text = [string]$u.tooltip
    $ni.Icon = $icons[[string]$u.icon]
    $menu.Items.Clear()
    foreach ($item in $u.items) {
      if ($item.separator) { [void]$menu.Items.Add('-'); continue }
      $lines = (Wrap-MenuText ([string]$item.label) $menu.Font ([int]$env:GRDR_TRAY_WRAP_PX)) -split "`n"
      for ($i = 0; $i -lt $lines.Count; $i++) {
        $mi = New-Object System.Windows.Forms.ToolStripMenuItem($lines[$i])
        $mi.AccessibleName = [string]$item.label
        $mi.ToolTipText = [string]$item.label
        $mi.Enabled = [bool]$item.enabled -and ($i -eq 0)
        $mi.Tag = [string]$item.id
        $mi.Add_Click({ param($s, $e) [Console]::Out.WriteLine([string]$s.Tag); [Console]::Out.Flush() })
        [void]$menu.Items.Add($mi)
      }
    }
  }
})
$timer.Start()
[System.Windows.Forms.Application]::Run()
"#;

#[derive(Serialize)]
struct HostItem<'a> {
    id: &'a str,
    label: &'a str,
    enabled: bool,
    separator: bool,
}

#[derive(Serialize)]
struct HostUpdate<'a> {
    tooltip: String,
    icon: &'static str,
    items: Vec<HostItem<'a>>,
}

pub struct TrayHost {
    child: Child,
    stdin: ChildStdin,
    clicks: Receiver<String>,
}

fn icon_key(state: DeviceSurfaceState) -> &'static str {
    match state {
        DeviceSurfaceState::Protected => "shield",
        DeviceSurfaceState::RequestsOnly | DeviceSurfaceState::ScanOnly => "info",
        DeviceSurfaceState::Degraded | DeviceSurfaceState::Stale | DeviceSurfaceState::Snoozed => {
            "warning"
        }
        DeviceSurfaceState::SafeMode => "error",
    }
}

impl TrayHost {
    pub fn start(initial_tooltip: &str) -> Result<Self, TrayError> {
        let limits = embedded_limits()
            .map_err(|e| TrayError::DaemonIpc(format!("embedded limits unavailable: {e}")))?;
        let mut child = Command::new(windows_powershell_exe()?)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-STA",
                "-WindowStyle",
                "Hidden",
                "-EncodedCommand",
                &encode_utf16le_base64(&[MENU_WRAP_FUNCTION, TRAY_HOST_BODY].concat()),
            ])
            .env("GRDR_TRAY_TOOLTIP", clip_tooltip(initial_tooltip))
            .env("GRDR_TRAY_TIMER_MS", limits.tray_host_timer_ms.to_string())
            .env("GRDR_TRAY_WRAP_PX", limits.tray_menu_wrap_px.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| TrayError::DaemonIpc(format!("tray icon host launch failed: {e}")))?;
        let stdin = child.stdin.take().ok_or_else(|| {
            TrayError::DaemonIpc("tray icon host exposed no input pipe".to_owned())
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            TrayError::DaemonIpc("tray icon host exposed no output pipe".to_owned())
        })?;
        let (sender, clicks) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            stdin,
            clicks,
        })
    }

    pub fn update(
        &mut self,
        tray: &TrayVm,
        tooltip: &str,
        menu: &[TrayMenuEntry],
        _locale: Locale,
    ) -> Result<(), TrayError> {
        let mut items = Vec::with_capacity(menu.len().saturating_mul(2));
        for (idx, entry) in menu.iter().enumerate() {
            items.push(HostItem {
                id: &entry.id,
                label: &entry.label,
                enabled: entry.enabled,
                separator: false,
            });
            if menu_divider_after(idx, entry) {
                items.push(HostItem {
                    id: "",
                    label: "",
                    enabled: false,
                    separator: true,
                });
            }
        }
        let update = HostUpdate {
            tooltip: clip_tooltip(tooltip),
            icon: icon_key(tray.surface_state),
            items,
        };
        let mut line = serde_json::to_string(&update)
            .map_err(|e| TrayError::DaemonIpc(format!("encode tray update: {e}")))?;
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .and_then(|()| self.stdin.flush())
            .map_err(|e| TrayError::DaemonIpc(format!("tray icon host is gone: {e}")))
    }

    pub fn next_click(&self, wait: Duration) -> Option<String> {
        self.clicks.recv_timeout(wait).ok()
    }
}

impl Drop for TrayHost {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn clip_tooltip(text: &str) -> String {
    grdr_strings::sanitize_untrusted_text(text)
        .chars()
        .take(TOOLTIP_MAX_CHARS)
        .collect()
}
