#Requires -Version 5.1
<#
.SYNOPSIS
    Master idempotent Windows 10/11 Guest Hardening, Anti-Artifact & Optimization Orchestrator.

.DESCRIPTION
    Audits and (ONLY when -Apply is explicitly passed) safely hardens and optimizes a Windows 10
    (22H2 / IoT Enterprise LTSC) or Windows 11 guest VM against anti-VM / sandbox / behavioral
    checks while strictly respecting Windows boot and PnP safety invariants.

    DEFAULT MODE:
      Safe, strictly read-only -AuditOnly (DryRun) mode. Modifies NOTHING on the system unless
      -Apply is explicitly passed in an elevated Administrator PowerShell 5.1 session.

    SAFETY & BACKUP GUARANTEES:
      - Creates a timestamped backup directory containing manifest.json, .reg exports,
        registry-values-backup.json, services-backup.json, bcd-state.json, power-backup.json,
        and win10-optimize-backup.json BEFORE applying any change.
      - NEVER corrupts boot-critical PnP Enum values (HardwareID, CompatibleIDs, Service, ClassGUID).
      - NEVER forces `bcdedit /set useplatformclock true` (HPET increases VM-exit timing overhead!).
      - Clearly distinguishes volatile boot-repopulated HKLM\HARDWARE\* keys from persistent OS state.
      - Full safe rollback via Restore-GuestVM.ps1 -BackupDir <dir> [-WhatIf].

.PARAMETER AuditOnly
    Runs in strictly read-only audit mode (default when -Apply is omitted).

.PARAMETER Apply
    Applies safe guest hardening & optimization changes after creating timestamped backups.
    Requires Administrator privileges.

.PARAMETER BackupDir
    Directory to store timestamped backup manifest and rollback artifacts when -Apply is used.
    Defaults to <ScriptRoot>\backups\backup-YYYYMMDD-HHmmss.

.PARAMETER Profile
    Hardware spoofing / tuning profile: 'Desktop' (default) or 'Laptop'.

.PARAMETER SkipTiming
    Skips TimingAndSystem.psm1 (BCD timer hygiene, power plan, display/EDID, WMI, TPM/Secure Boot).

.PARAMETER SkipHumanize
    Skips HumanizeGuest.psm1 (RAM/CPU/disk/resolution/uptime/profile humanization).

.PARAMETER SkipOptimizeWin10
    Skips OptimizeWin10.psm1 (Windows 10 low-latency/FPS power, MSI-mode, overhead & MMCSS tuning).

.PARAMETER ScrubLogs
    When combined with -Apply, backs up and scrubs VM references from C:\Windows\INF\setupapi.dev.log
    and affected Windows Event Logs. Has no destructive effect in AuditOnly mode.

.PARAMETER ReportPath
    Optional path to export the full structured JSON audit/apply report.

.EXAMPLE
    .\Harden-GuestVM.ps1 -AuditOnly
    Runs a complete read-only guest hardening audit without modifying anything.

.EXAMPLE
    .\Harden-GuestVM.ps1 -Apply -Profile Laptop -BackupDir C:\VMBackups\run1
    Creates a full backup in C:\VMBackups\run1 and applies safe Laptop-profile hardening & Win10 optimizations.
#>

[CmdletBinding()]
param(
    [switch]$AuditOnly,
    [switch]$Apply,
    [string]$BackupDir = '',
    [ValidateSet('Desktop', 'Laptop')][string]$Profile = 'Desktop',
    [switch]$SkipTiming,
    [switch]$SkipHumanize,
    [switch]$SkipOptimizeWin10,
    [switch]$ScrubLogs,
    [string]$ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# -----------------------------------------------------------------------------
# Mode & Privilege Validation
# -----------------------------------------------------------------------------
if ($AuditOnly -and $Apply) {
    throw 'Conflicting parameters: cannot specify both -AuditOnly and -Apply. Omit -Apply for safe read-only audit mode.'
}

$isApplyMode = [bool]$Apply
if (-not $isApplyMode) {
    $AuditOnly = $true
}

function Test-IsAdministrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

$isAdmin = Test-IsAdministrator
if ($isApplyMode -and -not $isAdmin) {
    throw 'Administrator privileges are REQUIRED for -Apply mode. Re-run from an elevated Windows PowerShell prompt (or run without -Apply for read-only -AuditOnly mode).'
}

# -----------------------------------------------------------------------------
# Resolve Paths & Import Modules
# -----------------------------------------------------------------------------
$scriptRoot = Split-Path -Path $MyInvocation.MyCommand.Path -Parent
$modulesDir = Join-Path $scriptRoot 'modules'

$requiredModules = @(
    'RegistryScrubber.psm1',
    'GuestToolsAudit.psm1',
    'TimingAndSystem.psm1',
    'HumanizeGuest.psm1',
    'OptimizeWin10.psm1'
)

foreach ($modFile in $requiredModules) {
    $fullModPath = Join-Path $modulesDir $modFile
    if (-not (Test-Path -LiteralPath $fullModPath)) {
        throw ("Required module not found: {0}" -f $fullModPath)
    }
    Import-Module -Name $fullModPath -Force -DisableNameChecking -ErrorAction Stop
}

# -----------------------------------------------------------------------------
# Banner & Backup Directory Initialization (Apply Mode Only)
# -----------------------------------------------------------------------------
$runTimestamp = Get-Date
$timestampTag = $runTimestamp.ToString('yyyyMMdd-HHmmss')

Write-Host '==============================================================================' -ForegroundColor Cyan
Write-Host '  Windows 10/11 Guest Hardening, Anti-Artifact & Win10 Optimization Suite' -ForegroundColor Cyan
Write-Host '==============================================================================' -ForegroundColor Cyan
Write-Host ("  Mode          : {0}" -f $(if ($isApplyMode) { 'APPLY (Backup-First Modifications Enabled)' } else { 'AUDIT-ONLY / DRY-RUN (Strictly Read-Only)' })) -ForegroundColor $(if ($isApplyMode) { 'Yellow' } else { 'Green' })
Write-Host ("  Profile       : {0}" -f $Profile)
Write-Host ("  Elevated      : {0}" -f $isAdmin)
Write-Host ("  PS Version    : {0}" -f $PSVersionTable.PSVersion.ToString())
Write-Host ("  ScrubLogs     : {0}" -f ([bool]$ScrubLogs))
if (-not $isAdmin) {
    Write-Host '  [NOTE] Non-elevated session: some privileged checks (bcdedit, TPM, thermal WMI) will report INFO.' -ForegroundColor DarkYellow
}

$effectiveBackupDir = ''
if ($isApplyMode) {
    if ([string]::IsNullOrWhiteSpace($BackupDir)) {
        $effectiveBackupDir = Join-Path $scriptRoot ("backups\backup-{0}" -f $timestampTag)
    }
    else {
        $effectiveBackupDir = $BackupDir
    }

    if (-not (Test-Path -LiteralPath $effectiveBackupDir)) {
        New-Item -Path $effectiveBackupDir -ItemType Directory -Force | Out-Null
    }
    New-Item -Path (Join-Path $effectiveBackupDir 'reg') -ItemType Directory -Force | Out-Null

    Write-Host ("  Backup Dir    : {0}" -f $effectiveBackupDir) -ForegroundColor Green

    # Export key baseline registry hives/paths before any module touches anything
    $baselineRegExports = @(
        @{ Key = 'HKLM\HARDWARE\DESCRIPTION\System'; File = 'reg\baseline_HARDWARE_DESCRIPTION_System.reg' },
        @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling'; File = 'reg\baseline_PowerThrottling.reg' },
        @{ Key = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile'; File = 'reg\baseline_Multimedia_SystemProfile.reg' },
        @{ Key = 'HKCU\Control Panel\Mouse'; File = 'reg\baseline_HKCU_Mouse.reg' },
        @{ Key = 'HKCU\System\GameConfigStore'; File = 'reg\baseline_HKCU_GameConfigStore.reg' }
    )
    $exportedRegFiles = New-Object System.Collections.ArrayList
    foreach ($exp in $baselineRegExports) {
        $destFile = Join-Path $effectiveBackupDir $exp.File
        try {
            $p = Start-Process -FilePath 'reg.exe' -ArgumentList @('export', $exp.Key, $destFile, '/y') -NoNewWindow -Wait -PassThru -ErrorAction SilentlyContinue
            if ($null -ne $p -and $p.ExitCode -eq 0) {
                [void]$exportedRegFiles.Add($exp.File)
            }
        }
        catch { }
    }

    # Write initial backup manifest BEFORE modifications
    $manifest = [PSCustomObject]@{
        SchemaVersion       = '1.1'
        CreatedAt           = $runTimestamp.ToString('o')
        ComputerName        = $env:COMPUTERNAME
        UserName            = $env:USERNAME
        Profile             = $Profile
        SkipTiming          = [bool]$SkipTiming
        SkipHumanize        = [bool]$SkipHumanize
        SkipOptimizeWin10   = [bool]$SkipOptimizeWin10
        ScrubLogs           = [bool]$ScrubLogs
        BaselineRegExports  = $exportedRegFiles.ToArray()
        BackupArtifacts     = @{
            RegistryValues  = 'registry-values-backup.json'
            Services        = 'services-backup.json'
            BcdState        = 'bcd-state.json'
            BcdRaw          = 'bcd-backup.txt'
            PowerScheme     = 'power-backup.json'
            Win10Optimize   = 'win10-optimize-backup.json'
            HumanizeCreated = 'humanize-created.json'
            SetupApiLogBak  = 'logs\setupapi.dev.log.bak'
        }
    }
    $manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $effectiveBackupDir 'manifest.json') -Encoding UTF8
}
Write-Host ''

# -----------------------------------------------------------------------------
# Execute Hardening & Audit Modules
# -----------------------------------------------------------------------------
$allFindings = New-Object System.Collections.ArrayList
$humanizeChecklist = @()
$win10SetupNotes = @()

Write-Host '[1/5] Running RegistryScrubber (Volatile HARDWARE\* vs Persistent Enum\* & Software)...' -ForegroundColor Cyan
$regResult = Invoke-RegistryScrubAudit -Apply:$isApplyMode -Profile $Profile -BackupDir $effectiveBackupDir
foreach ($f in $regResult.Findings) { [void]$allFindings.Add($f) }

Write-Host '[2/5] Running GuestToolsAudit (VMware/VBox/QEMU Tools, Pipes, Sandboxie & Logs)...' -ForegroundColor Cyan
$toolsResult = Invoke-GuestToolsAudit -Apply:$isApplyMode -ScrubLogs:$ScrubLogs -BackupDir $effectiveBackupDir
foreach ($f in $toolsResult.Findings) { [void]$allFindings.Add($f) }

if (-not $SkipTiming) {
    Write-Host '[3/5] Running TimingAndSystem (BCD Timers, Power Plan, Display/EDID, WMI, TPM/SecureBoot)...' -ForegroundColor Cyan
    $timingResult = Invoke-TimingAndSystemAudit -Apply:$isApplyMode -BackupDir $effectiveBackupDir
    foreach ($f in $timingResult.Findings) { [void]$allFindings.Add($f) }
}
else {
    Write-Host '[3/5] Skipping TimingAndSystem (-SkipTiming specified).' -ForegroundColor DarkGray
}

if (-not $SkipHumanize) {
    Write-Host '[4/5] Running HumanizeGuest (RAM/CPU/Disk/Resolution, Identity, Uptime & Profile Baseline)...' -ForegroundColor Cyan
    $humResult = Invoke-HumanizeGuestAudit -Apply:$isApplyMode -Profile $Profile -BackupDir $effectiveBackupDir
    foreach ($f in $humResult.Findings) { [void]$allFindings.Add($f) }
    $humanizeChecklist = $humResult.Checklist
}
else {
    Write-Host '[4/5] Skipping HumanizeGuest (-SkipHumanize specified).' -ForegroundColor DarkGray
}

if (-not $SkipOptimizeWin10) {
    Write-Host '[5/5] Running OptimizeWin10 (Low-Latency Power, Core Parking, PCIe MSI-Mode, Overhead & MMCSS)...' -ForegroundColor Cyan
    $optResult = Invoke-OptimizeWin10Audit -Apply:$isApplyMode -Profile $Profile -BackupDir $effectiveBackupDir
    foreach ($f in $optResult.Findings) { [void]$allFindings.Add($f) }
    $win10SetupNotes = $optResult.SetupNotes
}
else {
    Write-Host '[5/5] Skipping OptimizeWin10 (-SkipOptimizeWin10 specified).' -ForegroundColor DarkGray
}

# -----------------------------------------------------------------------------
# Display Structured Summary Table
# -----------------------------------------------------------------------------
Write-Host ''
Write-Host '==============================================================================' -ForegroundColor Cyan
Write-Host '  AUDIT & HARDENING RESULTS' -ForegroundColor Cyan
Write-Host '==============================================================================' -ForegroundColor Cyan

$statusCounts = @{
    PASS    = 0
    FIXED   = 0
    WARN    = 0
    FAIL    = 0
    INFO    = 0
    SKIPPED = 0
}

foreach ($item in $allFindings) {
    if ($statusCounts.ContainsKey($item.Status)) {
        $statusCounts[$item.Status] = $statusCounts[$item.Status] + 1
    }

    $color = 'White'
    switch ($item.Status) {
        'PASS'    { $color = 'Green' }
        'FIXED'   { $color = 'Cyan' }
        'WARN'    { $color = 'Yellow' }
        'FAIL'    { $color = 'Red' }
        'INFO'    { $color = 'Gray' }
        'SKIPPED' { $color = 'DarkGray' }
    }

    $volTag = if ($item.Volatile) { ' [VOLATILE]' } else { '' }
    Write-Host ("  [{0,-5}] [{1}] {2}{3}" -f $item.Status, $item.Module, $item.Check, $volTag) -ForegroundColor $color
    if (-not [string]::IsNullOrWhiteSpace($item.CurrentValue)) {
        Write-Host ("          Value  : {0}" -f $item.CurrentValue) -ForegroundColor DarkGray
    }
    if (-not [string]::IsNullOrWhiteSpace($item.Detail)) {
        Write-Host ("          Detail : {0}" -f $item.Detail) -ForegroundColor Gray
    }
    if ($item.Status -in @('FAIL', 'WARN') -and -not [string]::IsNullOrWhiteSpace($item.Recommendation)) {
        Write-Host ("          Action : {0}" -f $item.Recommendation) -ForegroundColor DarkYellow
    }
}

Write-Host ''
Write-Host '------------------------------------------------------------------------------' -ForegroundColor Cyan
Write-Host ("  SUMMARY: PASS={0} | FIXED={1} | WARN={2} | FAIL={3} | INFO={4} | TOTAL={5}" -f `
    $statusCounts['PASS'], $statusCounts['FIXED'], $statusCounts['WARN'], `
    $statusCounts['FAIL'], $statusCounts['INFO'], $allFindings.Count) -ForegroundColor Cyan
Write-Host '------------------------------------------------------------------------------' -ForegroundColor Cyan

if ($win10SetupNotes.Count -gt 0) {
    Write-Host ''
    Write-Host '  Windows 10 (22H2 / IoT Enterprise LTSC) Stealth Deployment Notes:' -ForegroundColor Cyan
    foreach ($note in $win10SetupNotes) {
        Write-Host ("    {0}" -f $note) -ForegroundColor Gray
    }
}

if ($humanizeChecklist.Count -gt 0) {
    Write-Host ''
    Write-Host '  Workstation & Browser Humanization Checklist:' -ForegroundColor Cyan
    foreach ($step in $humanizeChecklist) {
        Write-Host ("    {0}" -f $step) -ForegroundColor Gray
    }
}

if ($isApplyMode) {
    $reportObj = [PSCustomObject]@{
        Timestamp  = $runTimestamp.ToString('o')
        Mode       = 'Apply'
        Profile    = $Profile
        BackupDir  = $effectiveBackupDir
        Summary    = $statusCounts
        Findings   = $allFindings.ToArray()
    }
    $reportObj | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $effectiveBackupDir 'audit-report.json') -Encoding UTF8
    Write-Host ''
    Write-Host ("  [ROLLBACK] To revert applied changes, run:" ) -ForegroundColor Green
    Write-Host ("    .\Restore-GuestVM.ps1 -BackupDir `"{0}`" -WhatIf" -f $effectiveBackupDir) -ForegroundColor Green
}

if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $reportParent = Split-Path -Path $ReportPath -Parent
    if (-not [string]::IsNullOrWhiteSpace($reportParent) -and -not (Test-Path -LiteralPath $reportParent)) {
        New-Item -Path $reportParent -ItemType Directory -Force | Out-Null
    }
    $exportObj = [PSCustomObject]@{
        Timestamp = $runTimestamp.ToString('o')
        Mode      = if ($isApplyMode) { 'Apply' } else { 'AuditOnly' }
        Profile   = $Profile
        Summary   = $statusCounts
        Findings  = $allFindings.ToArray()
    }
    $exportObj | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ReportPath -Encoding UTF8
    Write-Host ("  [REPORT] Exported JSON report to: {0}" -f $ReportPath) -ForegroundColor Green
}

Write-Host ''
exit 0
