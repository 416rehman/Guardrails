# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

# Installs the per-user MSIX for the signed-in user and checks what the package promises: the
# aliases resolve, the manifest declares the startup tasks, the link scheme and one Start menu
# entry, the install reports itself as managed with no slots, the daemon finds its updater in the
# package folder under the package's authority, and agent settings land in the real user folder.
# Run it in a Windows 11 guest; it exits non-zero when an assertion fails.
#
# -NoInteractiveProfile is for a guest reached over SSH, where no user profile is loaded and the
# daemon cannot create its device key: starting the daemon is then reported as skipped.
param(
    [Parameter(Mandatory = $true)]
    [string]$Package,

    [Parameter(Mandatory = $true)]
    [string]$Certificate,

    [Parameter(Mandatory = $true)]
    [string]$PackageName,

    [Parameter(Mandatory = $true)]
    [string]$CliAlias,

    [Parameter(Mandatory = $true)]
    [string]$HookAlias,

    [Parameter(Mandatory = $true)]
    [string]$DaemonApplicationId,

    [Parameter(Mandatory = $true)]
    [string]$DaemonProgram,

    [Parameter(Mandatory = $true)]
    [string]$ProtocolScheme,

    [Parameter(Mandatory = $true)]
    [int]$StartupTaskCount,

    [Parameter(Mandatory = $true)]
    [string]$AgentId,

    [Parameter(Mandatory = $true)]
    [string]$AgentSettingsRelativePath,

    [switch]$NoInteractiveProfile,

    [int]$StartupWaitSeconds = 20
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$assertions = New-Object System.Collections.Generic.List[object]

function Add-Assertion {
    param([string]$Name, [bool]$Passed, [string]$Detail)
    $assertions.Add([PSCustomObject]@{ name = $Name; passed = $Passed; detail = $Detail }) | Out-Null
    $mark = if ($Passed) { "PASS" } else { "FAIL" }
    Write-Output "$mark [$Name] $Detail"
}

function Skip-Assertion {
    param([string]$Name, [string]$Reason)
    Write-Output "SKIP [$Name] $Reason"
}

function Invoke-Alias {
    param([string]$Alias, [string[]]$Arguments)
    $path = Join-Path $env:LOCALAPPDATA "Microsoft\WindowsApps\$Alias.exe"
    $output = & $path @Arguments 2>&1 | Out-String
    return [PSCustomObject]@{ path = $path; code = $LASTEXITCODE; output = $output }
}

function Invoke-InPackage {
    param($Installed, [string]$Program, [string]$Arguments, [int]$WaitSeconds)
    $log = Join-Path $env:TEMP ("msix-e2e-" + [guid]::NewGuid().ToString("N") + ".log")
    $programPath = Join-Path $Installed.InstallLocation $Program
    $cmdArguments = '/c ""{0}"" {1} > "{2}" 2>&1' -f $programPath, $Arguments, $log
    Invoke-CommandInDesktopPackage -PackageFamilyName $Installed.PackageFamilyName -AppId $DaemonApplicationId `
        -Command "$env:SystemRoot\System32\cmd.exe" -Args $cmdArguments -PreventBreakaway
    Start-Sleep -Seconds $WaitSeconds
    if (Test-Path -LiteralPath $log) { return (Get-Content -LiteralPath $log -Raw) }
    return ""
}

Import-Certificate -FilePath $Certificate -CertStoreLocation Cert:\LocalMachine\TrustedPeople | Out-Null
Add-AppxPackage -Path $Package
$installed = Get-AppxPackage -Name $PackageName
Add-Assertion "package-installed" ($null -ne $installed) "Get-AppxPackage -Name $PackageName"
if ($null -eq $installed) { exit 1 }

foreach ($alias in @($CliAlias, $HookAlias)) {
    $path = Join-Path $env:LOCALAPPDATA "Microsoft\WindowsApps\$alias.exe"
    Add-Assertion "alias-$alias" (Test-Path -LiteralPath $path) $path
}

$manifest = Get-AppxPackageManifest $installed
$applications = @($manifest.Package.Applications.Application)
$extensions = @($applications | ForEach-Object { $_.Extensions.ChildNodes })
$protocols = @($extensions | Where-Object { $_.Category -eq "windows.protocol" } | ForEach-Object { $_.Protocol.Name })
$startupTasks = @($extensions | Where-Object { $_.Category -eq "windows.startupTask" })
Add-Assertion "protocol-scheme" ($protocols.Count -eq 1 -and $protocols[0] -eq $ProtocolScheme) ($protocols -join ",")
Add-Assertion "startup-tasks" ($startupTasks.Count -eq $StartupTaskCount) "$($startupTasks.Count) declared"
$startApps = @(Get-StartApps | Where-Object { $_.AppID -like "$($installed.PackageFamilyName)!*" })
Add-Assertion "one-start-menu-entry" ($startApps.Count -eq 1) "$($startApps.Count) Start menu entry"

$version = Invoke-Alias $CliAlias @("--version")
Add-Assertion "cli-version" ($version.code -eq 0 -and $version.output.Trim().Length -gt 0) $version.output.Trim()

$doctor = Invoke-Alias $CliAlias @("doctor", "install", "--json")
$details = $null
try { $details = ($doctor.output | ConvertFrom-Json).data.sections[0].details } catch { }
Add-Assertion "doctor-install-json" ($null -ne $details) "doctor install --json parsed"
if ($null -ne $details) {
    Add-Assertion "install-method" ($details.install_method -eq "msix") "$($details.install_method)"
    Add-Assertion "update-authority" ($details.update_authority -eq "managed") "$($details.update_authority)"
    Add-Assertion "no-slots" ($details.slot_state.kind -eq "none") "$($details.slot_state.kind)"
    Add-Assertion "package-full-name" ($details.package_full_name -eq $installed.PackageFullName) "$($details.package_full_name)"
}

$handover = Invoke-InPackage $installed $DaemonProgram "--prepare-handover" 12
Add-Assertion "updater-found-under-package-authority" ($handover -match "authority .managed.") $handover.Trim()

if ($NoInteractiveProfile) {
    Skip-Assertion "daemon-started" "no interactive user profile in this guest"
} else {
    $daemonLog = Invoke-InPackage $installed $DaemonProgram "" $StartupWaitSeconds
    $daemon = Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($DaemonProgram)) -ErrorAction SilentlyContinue
    Add-Assertion "daemon-started" ($null -ne $daemon) "$daemonLog".Trim()
    $slotBinaries = Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA "grdr") -Recurse -Filter "*.exe" -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match "updater-slots" }
    Add-Assertion "updater-slots-empty" (@($slotBinaries).Count -eq 0) "$(@($slotBinaries).Count) program(s) under updater-slots"
}

$hook = Invoke-Alias $CliAlias @("hook", "install", "--agent", $AgentId, "--apply")
$settings = Join-Path $env:USERPROFILE $AgentSettingsRelativePath
Add-Assertion "hook-install" ($hook.code -eq 0) $hook.output.Trim()
Add-Assertion "settings-in-real-folder" (Test-Path -LiteralPath $settings) $settings
$privateCopies = Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA "Packages\$($installed.PackageFamilyName)") -Recurse -Filter "settings.json" -ErrorAction SilentlyContinue
Add-Assertion "no-package-private-copy" (@($privateCopies).Count -eq 0) "$(@($privateCopies).Count) settings file(s) inside the package data folder"

$failed = @($assertions | Where-Object { -not $_.passed })
Write-Output ("msix-guest-e2e: {0} assertion(s), {1} failed" -f $assertions.Count, $failed.Count)
if ($failed.Count -gt 0) { exit 1 }
