#Requires -Version 5.1
<#
.SYNOPSIS
    Safe rollback script that restores registry keys, services, BCD timer settings,
    power plan settings, MSI-mode properties, and setupapi.dev.log from a backup created
    by Harden-GuestVM.ps1.

.DESCRIPTION
    Supports -WhatIf and -Confirm via standard PowerShell ShouldProcess semantics.
    Restores ONLY tracked values captured in the backup directory's manifest and JSON
    snapshots — never modifies boot-critical PnP HardwareID, CompatibleIDs, Service,
    or ClassGUID properties.

.PARAMETER BackupDir
    Path to a backup directory created by Harden-GuestVM.ps1 -Apply (must contain manifest.json).

.PARAMETER SkipRegistry
    Skips restoring RegistryScrubber registry value snapshots.

.PARAMETER SkipServices
    Skips restoring GuestToolsAudit service start types and states.

.PARAMETER SkipBcd
    Skips restoring BCD timer settings (useplatformclock, useplatformtick, disabledynamictick, tscsyncpolicy).

.PARAMETER SkipPower
    Skips restoring the original active Windows power scheme.

.PARAMETER SkipLogs
    Skips restoring C:\Windows\INF\setupapi.dev.log from logs\setupapi.dev.log.bak.

.PARAMETER SkipOptimizeWin10
    Skips restoring OptimizeWin10.psm1 changes (power sub-settings, MSI-mode, telemetry/MMCSS/input tweaks).

.PARAMETER RemoveHumanizeFiles
    Optionally removes benign user profile files created by HumanizeGuest.psm1 (listed in humanize-created.json).

.EXAMPLE
    .\Restore-GuestVM.ps1 -BackupDir .\backups\backup-20261212-190000 -WhatIf
    Previews every restore action safely without modifying the system.
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)][string]$BackupDir,
    [switch]$SkipRegistry,
    [switch]$SkipServices,
    [switch]$SkipBcd,
    [switch]$SkipPower,
    [switch]$SkipLogs,
    [switch]$SkipOptimizeWin10,
    [switch]$RemoveHumanizeFiles
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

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

function Convert-StartCodeToStartupType {
    param([int]$Code)
    switch ($Code) {
        0 { return 'Boot' }
        1 { return 'System' }
        2 { return 'Automatic' }
        3 { return 'Manual' }
        4 { return 'Disabled' }
        default { return 'Manual' }
    }
}

function Test-IsSafeRestoreRegistryTarget {
    param(
        [string]$RegistryPath,
        [string]$PropertyName
    )

    # Hard safety invariant: under Enum\*, ONLY FriendlyName, DeviceDesc, or MSISupported under MessageSignaledInterruptProperties
    if ($RegistryPath -match '(?i)\\CurrentControlSet\\Enum\\') {
        if ($PropertyName -in @('FriendlyName', 'DeviceDesc')) {
            return $true
        }
        if ($PropertyName -eq 'MSISupported' -and $RegistryPath -match '(?i)\\MessageSignaledInterruptProperties$') {
            return $true
        }
        return $false
    }
    return $true
}

function Restore-SingleRegistryEntry {
    param(
        [Parameter(Mandatory = $true)]$Entry,
        [Parameter(Mandatory = $true)][System.Management.Automation.PSCmdlet]$CallerCmdlet
    )

    $regPath = [string]$Entry.RegistryPath
    $propName = [string]$Entry.PropertyName
    $existed = [bool]$Entry.Existed

    if (-not (Test-IsSafeRestoreRegistryTarget -RegistryPath $regPath -PropertyName $propName)) {
        Write-Warning ("SAFETY BLOCK: Skipping unsafe Enum property restore '{0}\{1}'." -f $regPath, $propName)
        return
    }

    if ($existed) {
        $actionDesc = "Restore '{0}' = '{1}'" -f $propName, $(if ($Entry.OriginalValue -is [array]) { $Entry.OriginalValue -join ' | ' } else { [string]$Entry.OriginalValue })
        if ($CallerCmdlet.ShouldProcess($regPath, $actionDesc)) {
            try {
                if (-not (Test-Path -LiteralPath $regPath)) {
                    New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
                }
                $kind = if ($Entry.PSObject.Properties.Name -contains 'ValueKind' -and -not [string]::IsNullOrWhiteSpace($Entry.ValueKind)) { [string]$Entry.ValueKind } else { 'String' }
                $valToWrite = $Entry.OriginalValue
                if ($kind -eq 'MultiString') {
                    $valToWrite = [string[]]@($Entry.OriginalValue | ForEach-Object { [string]$_ })
                }
                elseif ($kind -eq 'DWord') {
                    $valToWrite = [int]$Entry.OriginalValue
                }
                New-ItemProperty -LiteralPath $regPath -Name $propName -Value $valToWrite -PropertyType $kind -Force -ErrorAction Stop | Out-Null
                Write-Host ("  [OK] Restored {0}\{1}" -f $regPath, $propName) -ForegroundColor Green
            }
            catch {
                Write-Warning ("  [WARN] Failed to restore {0}\{1}: {2}" -f $regPath, $propName, $_.Exception.Message)
            }
        }
    }
    else {
        if ($CallerCmdlet.ShouldProcess($regPath, ("Remove added value '{0}'" -f $propName))) {
            try {
                if (Test-Path -LiteralPath $regPath) {
                    Remove-ItemProperty -LiteralPath $regPath -Name $propName -ErrorAction SilentlyContinue
                    Write-Host ("  [OK] Removed added property {0}\{1}" -f $regPath, $propName) -ForegroundColor Green
                }
            }
            catch {
                Write-Warning ("  [WARN] Failed to remove {0}\{1}: {2}" -f $regPath, $propName, $_.Exception.Message)
            }
        }
    }
}

function Restore-SingleServiceEntry {
    param(
        [Parameter(Mandatory = $true)]$SvcEntry,
        [Parameter(Mandatory = $true)][System.Management.Automation.PSCmdlet]$CallerCmdlet
    )

    $name = [string]$SvcEntry.ServiceName
    $startCode = [int]$SvcEntry.OriginalStartCode
    $origStatus = [string]$SvcEntry.OriginalStatus
    $startupType = Convert-StartCodeToStartupType -Code $startCode

    if ($CallerCmdlet.ShouldProcess(("Service:{0}" -f $name), ("Restore StartupType={0} (Start={1}), OriginalStatus={2}" -f $startupType, $startCode, $origStatus))) {
        try {
            $svcReg = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
            if (Test-Path -LiteralPath $svcReg) {
                Set-ItemProperty -LiteralPath $svcReg -Name 'Start' -Value $startCode -Type DWord -ErrorAction Stop
            }
            if ($origStatus -eq 'Running') {
                Start-Service -Name $name -ErrorAction SilentlyContinue
            }
            Write-Host ("  [OK] Restored service '{0}' (Start={1}, TargetStatus={2})" -f $name, $startCode, $origStatus) -ForegroundColor Green
        }
        catch {
            Write-Warning ("  [WARN] Failed to restore service '{0}': {1}" -f $name, $_.Exception.Message)
        }
    }
}

# -----------------------------------------------------------------------------
# Validate Backup Directory & Manifest
# -----------------------------------------------------------------------------
if (-not (Test-Path -LiteralPath $BackupDir)) {
    throw ("Backup directory does not exist: {0}" -f $BackupDir)
}

$manifestPath = Join-Path $BackupDir 'manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath)) {
    throw ("Backup manifest not found: {0}. Ensure BackupDir points to a backup created by Harden-GuestVM.ps1 -Apply." -f $manifestPath)
}

$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$isAdmin = Test-IsAdministrator

if (-not $WhatIfPreference -and -not $isAdmin) {
    throw 'Administrator privileges are REQUIRED to restore system settings (use -WhatIf to preview without elevation).'
}

Write-Host '==============================================================================' -ForegroundColor Cyan
Write-Host '  Windows 10/11 Guest VM Rollback (Restore-GuestVM.ps1)' -ForegroundColor Cyan
Write-Host '==============================================================================' -ForegroundColor Cyan
Write-Host ("  Backup Dir    : {0}" -f $BackupDir)
Write-Host ("  Created At    : {0}" -f $manifest.CreatedAt)
Write-Host ("  Profile       : {0}" -f $manifest.Profile)
Write-Host ("  WhatIf Mode   : {0}" -f ([bool]$WhatIfPreference))
Write-Host ''

# -----------------------------------------------------------------------------
# 1. Restore RegistryScrubber Snapshots
# -----------------------------------------------------------------------------
if (-not $SkipRegistry) {
    Write-Host '[1/6] Restoring RegistryScrubber snapshots...' -ForegroundColor Cyan
    $regSnapPath = Join-Path $BackupDir 'registry-values-backup.json'
    if (Test-Path -LiteralPath $regSnapPath) {
        $regEntries = @(Get-Content -LiteralPath $regSnapPath -Raw -Encoding UTF8 | ConvertFrom-Json)
        foreach ($entry in $regEntries) {
            Restore-SingleRegistryEntry -Entry $entry -CallerCmdlet $PSCmdlet
        }
    }
    else {
        Write-Host '  [INFO] No registry-values-backup.json present (no registry edits were recorded).' -ForegroundColor Gray
    }
}
else {
    Write-Host '[1/6] Skipping Registry restore (-SkipRegistry).' -ForegroundColor DarkGray
}

# -----------------------------------------------------------------------------
# 2. Restore GuestToolsAudit Services
# -----------------------------------------------------------------------------
if (-not $SkipServices) {
    Write-Host '[2/6] Restoring GuestToolsAudit services...' -ForegroundColor Cyan
    $svcSnapPath = Join-Path $BackupDir 'services-backup.json'
    if (Test-Path -LiteralPath $svcSnapPath) {
        $svcEntries = @(Get-Content -LiteralPath $svcSnapPath -Raw -Encoding UTF8 | ConvertFrom-Json)
        foreach ($se in $svcEntries) {
            Restore-SingleServiceEntry -SvcEntry $se -CallerCmdlet $PSCmdlet
        }
    }
    else {
        Write-Host '  [INFO] No services-backup.json present (no guest tool services were modified).' -ForegroundColor Gray
    }
}
else {
    Write-Host '[2/6] Skipping Services restore (-SkipServices).' -ForegroundColor DarkGray
}

# -----------------------------------------------------------------------------
# 3. Restore BCD Timer Settings
# -----------------------------------------------------------------------------
if (-not $SkipBcd) {
    Write-Host '[3/6] Restoring BCD timer configuration...' -ForegroundColor Cyan
    $bcdSnapPath = Join-Path $BackupDir 'bcd-state.json'
    if (Test-Path -LiteralPath $bcdSnapPath) {
        $bcdState = Get-Content -LiteralPath $bcdSnapPath -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($keyName in @('useplatformclock', 'useplatformtick', 'disabledynamictick', 'tscsyncpolicy')) {
            $origVal = $null
            if ($bcdState.PSObject.Properties.Name -contains $keyName) {
                $origVal = $bcdState.$keyName
            }
            if ($null -eq $origVal -or [string]::IsNullOrWhiteSpace([string]$origVal)) {
                if ($PSCmdlet.ShouldProcess(("BCD {{current}}\{0}" -f $keyName), 'Delete BCD value (was originally absent)')) {
                    & bcdedit.exe /deletevalue $keyName 2>$null | Out-Null
                    Write-Host ("  [OK] Deleted BCD value '{0}' (restored to absent default)." -f $keyName) -ForegroundColor Green
                }
            }
            else {
                if ($PSCmdlet.ShouldProcess(("BCD {{current}}\{0}" -f $keyName), ("Set BCD value to '{0}'" -f $origVal))) {
                    & bcdedit.exe /set $keyName ([string]$origVal) 2>$null | Out-Null
                    if ($LASTEXITCODE -eq 0) {
                        Write-Host ("  [OK] Restored BCD '{0}' = '{1}'." -f $keyName, $origVal) -ForegroundColor Green
                    }
                    else {
                        Write-Warning ("  [WARN] bcdedit /set {0} {1} returned exit code {2}." -f $keyName, $origVal, $LASTEXITCODE)
                    }
                }
            }
        }
    }
    else {
        Write-Host '  [INFO] No bcd-state.json present (BCD timer settings were not modified).' -ForegroundColor Gray
    }
}
else {
    Write-Host '[3/6] Skipping BCD restore (-SkipBcd).' -ForegroundColor DarkGray
}

# -----------------------------------------------------------------------------
# 4. Read Authoritative Pre-Run Power Plan (TimingAndSystem)
#    (Activated AFTER Step 5a so OptimizeWin10's later snapshot cannot overwrite it!)
# -----------------------------------------------------------------------------
$authoritativePowerGuid = ''
$authoritativePowerName = ''
if (-not $SkipPower) {
    Write-Host '[4/6] Loading pre-run Windows Power Plan backup...' -ForegroundColor Cyan
    $powerSnapPath = Join-Path $BackupDir 'power-backup.json'
    if (Test-Path -LiteralPath $powerSnapPath) {
        $pState = Get-Content -LiteralPath $powerSnapPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not [string]::IsNullOrWhiteSpace([string]$pState.OriginalGuid)) {
            $authoritativePowerGuid = [string]$pState.OriginalGuid
            $authoritativePowerName = [string]$pState.OriginalName
            Write-Host ("  [INFO] Recorded authoritative pre-run power plan: {0} ({1}); will activate after AC sub-setting restore." -f $authoritativePowerName, $authoritativePowerGuid) -ForegroundColor Gray
        }
    }
    else {
        Write-Host '  [INFO] No power-backup.json present.' -ForegroundColor Gray
    }
}
else {
    Write-Host '[4/6] Skipping Power Plan restore (-SkipPower).' -ForegroundColor DarkGray
}

# -----------------------------------------------------------------------------
# 5. Restore OptimizeWin10 Changes (Power Sub-Settings, Services, Registry, MSI-Mode)
# -----------------------------------------------------------------------------
$optPowerGuid = ''
$optPowerName = ''
if (-not $SkipOptimizeWin10) {
    Write-Host '[5/6] Restoring OptimizeWin10 settings (Power, Services, Registry, MSI-Mode)...' -ForegroundColor Cyan
    $optSnapPath = Join-Path $BackupDir 'win10-optimize-backup.json'
    if (Test-Path -LiteralPath $optSnapPath) {
        $optData = Get-Content -LiteralPath $optSnapPath -Raw -Encoding UTF8 | ConvertFrom-Json

        # 5a. Restore AC processor/USB sub-settings on OptimizeWin10's captured scheme first
        if ($null -ne $optData.PowerBackup -and -not $SkipPower) {
            $pb = $optData.PowerBackup
            $subProc = '54533251-82be-4824-96c1-47b60b740d00'
            $cpMinCores = '0cc5b647-c1df-4637-891a-dec35c318583'
            $procMin    = '893dee8e-2bef-41e0-89c6-b55d0929964c'
            $subUsb     = '2a737441-1930-4402-8d77-b2bebba308a3'
            $usbSuspend = '48e6b7a6-50f5-4782-a5d4-53bb8f07e226'

            if (-not [string]::IsNullOrWhiteSpace([string]$pb.OriginalSchemeGuid)) {
                $optPowerGuid = [string]$pb.OriginalSchemeGuid
                $optPowerName = [string]$pb.OriginalSchemeName
                if ($PSCmdlet.ShouldProcess(("PowerScheme:{0}" -f $optPowerGuid), ("Restore Win10 AC processor/USB values on scheme ({0})" -f $optPowerName))) {
                    if ($null -ne $pb.OriginalCoreParkAc) {
                        & powercfg.exe /setacvalueindex $optPowerGuid $subProc $cpMinCores ([int]$pb.OriginalCoreParkAc) 2>$null | Out-Null
                    }
                    if ($null -ne $pb.OriginalProcMinAc) {
                        & powercfg.exe /setacvalueindex $optPowerGuid $subProc $procMin ([int]$pb.OriginalProcMinAc) 2>$null | Out-Null
                    }
                    if ($null -ne $pb.OriginalUsbSuspAc) {
                        & powercfg.exe /setacvalueindex $optPowerGuid $subUsb $usbSuspend ([int]$pb.OriginalUsbSuspAc) 2>$null | Out-Null
                    }
                    Write-Host ("  [OK] Restored Win10 AC processor/USB sub-settings on ({0})." -f $optPowerName) -ForegroundColor Green
                }
            }
        }

        # 5b. Services disabled by OptimizeWin10 (DiagTrack, dmwappushservice, SysMain)
        if ($null -ne $optData.Services -and -not $SkipServices) {
            foreach ($s in @($optData.Services)) {
                Restore-SingleServiceEntry -SvcEntry $s -CallerCmdlet $PSCmdlet
            }
        }

        # 5c. Registry values (PowerThrottling, GameDVR, BackgroundApps, Mouse, MMCSS)
        if ($null -ne $optData.RegistryValues -and -not $SkipRegistry) {
            foreach ($r in @($optData.RegistryValues)) {
                Restore-SingleRegistryEntry -Entry $r -CallerCmdlet $PSCmdlet
            }
        }

        # 5d. PCIe MSI-Mode values
        if ($null -ne $optData.MsiModeValues -and -not $SkipRegistry) {
            foreach ($m in @($optData.MsiModeValues)) {
                Restore-SingleRegistryEntry -Entry $m -CallerCmdlet $PSCmdlet
            }
        }
    }
    else {
        Write-Host '  [INFO] No win10-optimize-backup.json present.' -ForegroundColor Gray
    }
}
else {
    Write-Host '[5/6] Skipping OptimizeWin10 restore (-SkipOptimizeWin10).' -ForegroundColor DarkGray
}

# 5e. Activate the true pre-run power plan LAST (preferring TimingAndSystem's power-backup.json over OptimizeWin10's post-switch snapshot)
if (-not $SkipPower) {
    $finalPowerGuid = if (-not [string]::IsNullOrWhiteSpace($authoritativePowerGuid)) { $authoritativePowerGuid } else { $optPowerGuid }
    $finalPowerName = if (-not [string]::IsNullOrWhiteSpace($authoritativePowerGuid)) { $authoritativePowerName } else { $optPowerName }
    if (-not [string]::IsNullOrWhiteSpace($finalPowerGuid)) {
        if ($PSCmdlet.ShouldProcess('Windows Power Plan', ("Activate true pre-run scheme {0} ({1})" -f $finalPowerGuid, $finalPowerName))) {
            & powercfg.exe /setactive $finalPowerGuid 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) {
                Write-Host ("  [OK] Activated pre-run power plan: {0} ({1})" -f $finalPowerName, $finalPowerGuid) -ForegroundColor Green
            }
            else {
                Write-Warning ("  [WARN] Failed to activate power scheme {0}." -f $finalPowerGuid)
            }
        }
    }
}

# -----------------------------------------------------------------------------
# 6. Restore setupapi.dev.log & Optional Cleanup of Humanize Files
# -----------------------------------------------------------------------------
Write-Host '[6/6] Checking log backups & optional humanization cleanup...' -ForegroundColor Cyan
if (-not $SkipLogs) {
    $setupApiBak = Join-Path $BackupDir 'logs\setupapi.dev.log.bak'
    $setupApiDest = Join-Path $env:SystemRoot 'INF\setupapi.dev.log'
    if (Test-Path -LiteralPath $setupApiBak) {
        if ($PSCmdlet.ShouldProcess($setupApiDest, ("Restore from {0}" -f $setupApiBak))) {
            Copy-Item -LiteralPath $setupApiBak -Destination $setupApiDest -Force -ErrorAction Stop
            Write-Host '  [OK] Restored C:\Windows\INF\setupapi.dev.log from backup.' -ForegroundColor Green
        }
    }
    else {
        Write-Host '  [INFO] No setupapi.dev.log.bak present (logs were not scrubbed).' -ForegroundColor Gray
    }
}

if ($RemoveHumanizeFiles) {
    $humFile = Join-Path $BackupDir 'humanize-created.json'
    if (Test-Path -LiteralPath $humFile) {
        $paths = @(Get-Content -LiteralPath $humFile -Raw -Encoding UTF8 | ConvertFrom-Json)
        # Remove files first, then empty folders in reverse order
        [Array]::Reverse($paths)
        foreach ($p in $paths) {
            if (Test-Path -LiteralPath $p) {
                $item = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
                if ($null -ne $item -and -not $item.PSIsContainer) {
                    if ($PSCmdlet.ShouldProcess($p, 'Remove benign humanization file')) {
                        Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
                        Write-Host ("  [OK] Removed {0}" -f $p) -ForegroundColor Green
                    }
                }
                elseif ($null -ne $item -and $item.PSIsContainer) {
                    $children = @(Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue)
                    if ($children.Count -eq 0) {
                        if ($PSCmdlet.ShouldProcess($p, 'Remove empty humanization directory')) {
                            Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
                            Write-Host ("  [OK] Removed empty dir {0}" -f $p) -ForegroundColor Green
                        }
                    }
                }
            }
        }
    }
}

Write-Host ''
Write-Host 'Rollback sequence completed. Reboot Windows for BCD, service, MSI-mode, and MMCSS restorations to take full effect.' -ForegroundColor Cyan
exit 0
