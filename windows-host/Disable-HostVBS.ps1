<#
.SYNOPSIS
    Audits and safely disables Windows VBS, HVCI (Memory Integrity), and Hyper-V
    hypervisor launch so Tier-2 hypervisors (VirtualBox 7.x, VMware Workstation 17.x)
    can run in native VT-x/AMD-V mode instead of degraded WHPX/NEM ("green turtle") mode.

.DESCRIPTION
    Windows 11 (including Home edition) runs Microsoft's micro-hypervisor (hvix64.exe)
    underneath the host OS whenever Virtualization-Based Security (VBS), Memory Integrity
    (HVCI), Credential Guard, WSL2, or Hyper-V is enabled. While active, hvix64.exe holds
    exclusive Ring -1 ownership of Intel VT-x / AMD-V, forcing:
      - Oracle VirtualBox 7.x into NEM/WHPX ("green turtle") mode (5x-15x worse RDTSC/CPUID
        VM-exit latency, broken/filtered CPUID/MSR behavior, no unrestricted guest).
      - VMware Workstation 17.x into User-Mode Monitor (UMM) over WHPX.

    This script:
      1. Audits current OS edition, VBS/HVCI/Credential Guard status, HvHost service,
         Windows optional virtualization features, WSL2 state, BCD hypervisorlaunchtype,
         and VirtualBox NEM/WHPX status (read-only when -AuditOnly is used).
      2. Requires Administrator elevation before modifying anything (unless -AuditOnly).
      3. Supports -WhatIf / -Confirm via standard PowerShell ShouldProcess.
      4. Exports timestamped backups of BCD and affected DeviceGuard/LSA registry keys
         prior to making any changes, and prints exact rollback commands.

    SECURITY WARNING:
      Disabling VBS / HVCI reduces Windows host kernel isolation and prevents WSL2,
      Windows Sandbox, and Hyper-V VMs from running until re-enabled.

.PARAMETER AuditOnly
    Performs a strictly read-only inspection of host virtualization, VBS, HVCI, WSL2,
    and VirtualBox NEM/WHPX state. Does not modify BCD or registry and does not require
    Administrator elevation (though BCD enumeration requires elevation to read).

.PARAMETER BackupDir
    Directory where timestamped BCD and registry backups are written before applying
    changes. Defaults to "<ScriptDir>\backups\vbs-backup-<timestamp>".

.PARAMETER DisableOptionalFeatures
    Also disables enabled Windows optional features that force hvix64.exe launch
    (VirtualMachinePlatform, HypervisorPlatform, Microsoft-Hyper-V-All,
    Containers-DisposableClientVM). Requires reboot.

.PARAMETER DisableCredentialGuard
    Also sets HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LsaCfgFlags = 0 if Credential
    Guard is configured.

.PARAMETER VBoxManagePath
    Optional explicit path to VBoxManage.exe for NEM/WHPX ("green turtle") verification.

.EXAMPLE
    .\Disable-HostVBS.ps1 -AuditOnly
    Performs a read-only audit of VBS/HVCI/Hyper-V/NEM state on the current host.

.EXAMPLE
    .\Disable-HostVBS.ps1 -WhatIf
    Shows every backup, BCD, and registry action that would be executed without modifying the host.

.EXAMPLE
    .\Disable-HostVBS.ps1
    (Run as Administrator) Backs up BCD & DeviceGuard keys, disables VBS/HVCI and hypervisor launch.

.NOTES
    Compatibility : Windows PowerShell 5.1 (Desktop) and Windows 10/11 Home/Pro/Enterprise.
    Author        : Tier-2 Windows-Host Hypervisor Stealth Engineering
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch]$AuditOnly,

    [string]$BackupDir = '',

    [switch]$DisableOptionalFeatures,

    [switch]$DisableCredentialGuard,

    [string]$VBoxManagePath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ==============================================================================
# Helper Functions (100% Windows PowerShell 5.1 Compatible)
# ==============================================================================

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-RegistryValueSafe {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )
    try {
        if (-not (Test-Path -LiteralPath $Path)) {
            return $null
        }
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
        if ($null -eq $item) {
            return $null
        }
        return $item.$Name
    }
    catch {
        return $null
    }
}

function Find-VBoxManage {
    param([string]$ExplicitPath)
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (Test-Path -LiteralPath $ExplicitPath) {
            return $ExplicitPath
        }
        return $null
    }
    $candidates = @(
        "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe",
        "${env:ProgramFiles(x86)}\Oracle\VirtualBox\VBoxManage.exe"
    )
    if ($env:VBOX_MSI_INSTALL_PATH) {
        $candidates = @((Join-Path $env:VBOX_MSI_INSTALL_PATH 'VBoxManage.exe')) + $candidates
    }
    foreach ($cand in $candidates) {
        if ($cand -and (Test-Path -LiteralPath $cand)) {
            return $cand
        }
    }
    $cmd = Get-Command 'VBoxManage.exe' -ErrorAction SilentlyContinue
    if ($null -ne $cmd) {
        return $cmd.Source
    }
    return $null
}

function Write-SectionHeader {
    param([Parameter(Mandatory = $true)][string]$Title)
    Write-Host ''
    Write-Host ('=' * 78) -ForegroundColor Cyan
    Write-Host ("  " + $Title) -ForegroundColor Cyan
    Write-Host ('=' * 78) -ForegroundColor Cyan
}

function Write-StatusLine {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][string]$Value,
        [ValidateSet('OK', 'WARN', 'CRIT', 'INFO')]
        [string]$Level = 'INFO'
    )
    $color = 'Gray'
    $tag = '[INFO]'
    switch ($Level) {
        'OK'   { $color = 'Green';  $tag = '[ OK ]' }
        'WARN' { $color = 'Yellow'; $tag = '[WARN]' }
        'CRIT' { $color = 'Red';    $tag = '[CRIT]' }
        'INFO' { $color = 'Cyan';   $tag = '[INFO]' }
    }
    $paddedLabel = $Label.PadRight(44)
    Write-Host ("{0} {1} : {2}" -f $tag, $paddedLabel, $Value) -ForegroundColor $color
}

function Get-HostVirtualizationAudit {
    param([string]$VBoxPath)

    $isAdmin = Test-IsAdministrator

    # 1. OS & Hardware
    $os = $null
    $cs = $null
    try { $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop } catch {}
    try { $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop } catch {}

    $osCaption = if ($null -ne $os) { $os.Caption } else { 'Unknown' }
    $osVersion = if ($null -ne $os) { $os.Version } else { 'Unknown' }
    $osBuild   = if ($null -ne $os) { $os.BuildNumber } else { 'Unknown' }
    $isHomeEdition = ($osCaption -match 'Home')
    $hypervisorPresent = if ($null -ne $cs) { [bool]$cs.HypervisorPresent } else { $false }

    # 2. DeviceGuard / VBS WMI state
    $dg = $null
    $vbsStatus = $null
    $vbsStatusText = 'Unavailable'
    $secServicesConfigured = @()
    $secServicesRunning = @()
    try {
        $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction Stop
        if ($null -ne $dg) {
            $vbsStatus = [int]$dg.VirtualizationBasedSecurityStatus
            switch ($vbsStatus) {
                0 { $vbsStatusText = '0 (Not Enabled)' }
                1 { $vbsStatusText = '1 (Enabled, Not Running)' }
                2 { $vbsStatusText = '2 (Enabled and Running)' }
                default { $vbsStatusText = "$vbsStatus (Unknown)" }
            }
            if ($null -ne $dg.SecurityServicesConfigured) {
                $secServicesConfigured = @($dg.SecurityServicesConfigured | Where-Object { [int]$_ -ne 0 })
            }
            if ($null -ne $dg.SecurityServicesRunning) {
                $secServicesRunning = @($dg.SecurityServicesRunning | Where-Object { [int]$_ -ne 0 })
            }
        }
    }
    catch {
        $vbsStatusText = 'Query failed (WMI namespace unavailable)'
    }

    # 3. Registry keys for DeviceGuard / HVCI / Credential Guard
    $dgRegPath   = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'
    $hvciRegPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'
    $lsaRegPath  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'

    $regEnableVbs   = Get-RegistryValueSafe -Path $dgRegPath -Name 'EnableVirtualizationBasedSecurity'
    $regReqPlatform = Get-RegistryValueSafe -Path $dgRegPath -Name 'RequirePlatformSecurityFeatures'
    $regDgLocked    = Get-RegistryValueSafe -Path $dgRegPath -Name 'Locked'
    $regHvciEnabled = Get-RegistryValueSafe -Path $hvciRegPath -Name 'Enabled'
    $regHvciLocked  = Get-RegistryValueSafe -Path $hvciRegPath -Name 'Locked'
    $regLsaCfgFlags = Get-RegistryValueSafe -Path $lsaRegPath -Name 'LsaCfgFlags'

    # 4. HvHost Service
    $hvHostSvc = Get-Service -Name 'HvHost' -ErrorAction SilentlyContinue
    $hvHostState = if ($null -ne $hvHostSvc) { "$($hvHostSvc.Status) (StartType=$($hvHostSvc.StartType))" } else { 'Not Installed' }

    # 5. BCD hypervisorlaunchtype (requires Admin)
    $bcdLaunchType = 'Requires Administrator to query'
    if ($isAdmin) {
        try {
            $bcdOut = & bcdedit.exe /enum '{current}' 2>&1 | Out-String
            if ($LASTEXITCODE -eq 0) {
                $m = [regex]::Match($bcdOut, '(?im)^\s*hypervisorlaunchtype\s+(\S+)')
                if ($m.Success) {
                    $bcdLaunchType = $m.Groups[1].Value.Trim()
                }
                else {
                    $bcdLaunchType = '<not explicitly set> (defaults to Auto if Hyper-V/VBS active)'
                }
            }
            else {
                $bcdLaunchType = "bcdedit error (exit $LASTEXITCODE)"
            }
        }
        catch {
            $bcdLaunchType = "Query error: $($_.Exception.Message)"
        }
    }

    # 6. Windows Optional Features (read-only CIM Win32_OptionalFeature works without Admin!)
    $targetFeatures = @(
        'VirtualMachinePlatform',
        'HypervisorPlatform',
        'Microsoft-Windows-Subsystem-Linux',
        'Microsoft-Hyper-V-All',
        'Microsoft-Hyper-V-Hypervisor',
        'Containers-DisposableClientVM'
    )
    $featureStates = New-Object System.Collections.ArrayList
    try {
        $allFeatures = Get-CimInstance -ClassName Win32_OptionalFeature -ErrorAction Stop
        foreach ($fname in $targetFeatures) {
            $match = $allFeatures | Where-Object { $_.Name -eq $fname } | Select-Object -First 1
            if ($null -ne $match) {
                $stateName = switch ([int]$match.InstallState) {
                    1 { 'Enabled' }
                    2 { 'Disabled' }
                    3 { 'Absent' }
                    default { "State($($match.InstallState))" }
                }
                [void]$featureStates.Add([PSCustomObject]@{
                    Name         = $fname
                    InstallState = [int]$match.InstallState
                    StateName    = $stateName
                })
            }
        }
    }
    catch {
        # Ignore if Win32_OptionalFeature unavailable
    }

    # 7. WSL2 check (read-only via registry Lxss)
    $wslDistros = @()
    $lxssPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss'
    if (Test-Path -LiteralPath $lxssPath) {
        try {
            $subkeys = Get-ChildItem -LiteralPath $lxssPath -ErrorAction SilentlyContinue
            foreach ($sk in $subkeys) {
                $dName = Get-RegistryValueSafe -Path $sk.PSPath -Name 'DistributionName'
                $dVer  = Get-RegistryValueSafe -Path $sk.PSPath -Name 'Version'
                if ($dName) {
                    $wslDistros += "$dName (WSL$dVer)"
                }
            }
        }
        catch {}
    }

    # 8. VirtualBox 7.x NEM/WHPX ("green turtle") detection
    $vboxFound = Find-VBoxManage -ExplicitPath $VBoxPath
    $vboxVersion = 'Not Installed'
    $vboxUnrestrictedGuest = 'N/A'
    $vboxNestedHwVirt = 'N/A'
    $vboxNemSuspected = $false
    if ($vboxFound) {
        try {
            $vboxVersion = (& $vboxFound --version 2>&1 | Out-String).Trim()
            $hostInfo = (& $vboxFound list hostinfo 2>&1 | Out-String)
            $mUnr = [regex]::Match($hostInfo, '(?im)Processor supports unrestricted guest:\s*(\S+)')
            if ($mUnr.Success) {
                $vboxUnrestrictedGuest = $mUnr.Groups[1].Value.Trim()
            }
            $mNest = [regex]::Match($hostInfo, '(?im)Processor supports nested HW virtualization:\s*(\S+)')
            if ($mNest.Success) {
                $vboxNestedHwVirt = $mNest.Groups[1].Value.Trim()
            }
            if ($hypervisorPresent -or ($vboxUnrestrictedGuest -eq 'no')) {
                $vboxNemSuspected = $true
            }
        }
        catch {
            $vboxVersion = "Error querying VBoxManage: $($_.Exception.Message)"
        }
    }

    # 9. VMware Workstation presence check
    $vmwareExe = $null
    foreach ($p in @(
        "${env:ProgramFiles(x86)}\VMware\VMware Workstation\vmware.exe",
        "$env:ProgramFiles\VMware\VMware Workstation\vmware.exe"
    )) {
        if (Test-Path -LiteralPath $p) {
            $vmwareExe = $p
            break
        }
    }

    return [PSCustomObject]@{
        IsAdministrator       = $isAdmin
        OSCaption             = $osCaption
        OSVersion             = $osVersion
        OSBuild               = $osBuild
        IsHomeEdition         = $isHomeEdition
        HypervisorPresent     = $hypervisorPresent
        VbsStatus             = $vbsStatus
        VbsStatusText         = $vbsStatusText
        SecurityServicesCfg   = $secServicesConfigured
        SecurityServicesRun   = $secServicesRunning
        RegEnableVbs          = $regEnableVbs
        RegReqPlatform        = $regReqPlatform
        RegDgLocked           = $regDgLocked
        RegHvciEnabled        = $regHvciEnabled
        RegHvciLocked         = $regHvciLocked
        RegLsaCfgFlags        = $regLsaCfgFlags
        HvHostState           = $hvHostState
        BcdHypervisorLaunch   = $bcdLaunchType
        OptionalFeatures      = $featureStates.ToArray()
        WslDistros            = $wslDistros
        VBoxManagePath        = $vboxFound
        VBoxVersion           = $vboxVersion
        VBoxUnrestrictedGuest = $vboxUnrestrictedGuest
        VBoxNestedHwVirt      = $vboxNestedHwVirt
        VBoxNemSuspected      = $vboxNemSuspected
        VMwareInstalled       = ($null -ne $vmwareExe)
    }
}

function Show-AuditReport {
    param([Parameter(Mandatory = $true)]$Audit)

    Write-SectionHeader 'Windows Host Virtualization / VBS / HVCI / NEM Audit'

    Write-StatusLine 'Operating System' "$($Audit.OSCaption) (Version $($Audit.OSVersion), Build $($Audit.OSBuild))" 'INFO'
    Write-StatusLine 'Running as Administrator' ([string]$Audit.IsAdministrator) $(if ($Audit.IsAdministrator) { 'OK' } else { 'WARN' })
    Write-StatusLine 'Win32_ComputerSystem.HypervisorPresent' ([string]$Audit.HypervisorPresent) $(if ($Audit.HypervisorPresent) { 'CRIT' } else { 'OK' })
    Write-StatusLine 'VBS Status (Win32_DeviceGuard)' $Audit.VbsStatusText $(if ($Audit.VbsStatus -eq 2) { 'CRIT' } elseif ($Audit.VbsStatus -eq 1) { 'WARN' } elseif ($Audit.VbsStatus -eq 0) { 'OK' } else { 'INFO' })

    $cfgText = if ($Audit.SecurityServicesCfg.Count -gt 0) { ($Audit.SecurityServicesCfg -join ', ') } else { 'None (0)' }
    $runText = if ($Audit.SecurityServicesRun.Count -gt 0) { ($Audit.SecurityServicesRun -join ', ') } else { 'None (0)' }
    Write-StatusLine 'DeviceGuard Services (Cfg / Running)' ("Configured=[$cfgText] | Running=[$runText] (1=CredGuard, 2=HVCI)") $(if ($Audit.SecurityServicesRun.Count -gt 0) { 'WARN' } else { 'OK' })

    $vbsRegStr  = if ($null -ne $Audit.RegEnableVbs)   { [string]$Audit.RegEnableVbs }   else { '<not set>' }
    $hvciRegStr = if ($null -ne $Audit.RegHvciEnabled) { [string]$Audit.RegHvciEnabled } else { '<not set>' }
    $lsaRegStr  = if ($null -ne $Audit.RegLsaCfgFlags) { [string]$Audit.RegLsaCfgFlags } else { '<not set>' }
    Write-StatusLine 'Reg: EnableVirtualizationBasedSecurity' $vbsRegStr $(if ($Audit.RegEnableVbs -eq 1) { 'CRIT' } elseif ($Audit.RegEnableVbs -eq 0) { 'OK' } else { 'INFO' })
    Write-StatusLine 'Reg: HVCI (Memory Integrity) Enabled' $hvciRegStr $(if ($Audit.RegHvciEnabled -eq 1) { 'CRIT' } elseif ($Audit.RegHvciEnabled -eq 0) { 'OK' } else { 'INFO' })
    Write-StatusLine 'Reg: LsaCfgFlags (Credential Guard)' $lsaRegStr $(if ($null -ne $Audit.RegLsaCfgFlags -and [int]$Audit.RegLsaCfgFlags -ne 0) { 'WARN' } else { 'OK' })

    if (($Audit.RegDgLocked -eq 1) -or ($Audit.RegHvciLocked -eq 1)) {
        Write-StatusLine 'UEFI Lock Flag (DeviceGuard/HVCI Locked)' "DeviceGuard.Locked=$($Audit.RegDgLocked), HVCI.Locked=$($Audit.RegHvciLocked)" 'WARN'
    }

    Write-StatusLine 'HvHost Service' $Audit.HvHostState $(if ($Audit.HvHostState -match '^Running') { 'WARN' } else { 'OK' })
    Write-StatusLine 'BCD hypervisorlaunchtype' $Audit.BcdHypervisorLaunch $(if ($Audit.BcdHypervisorLaunch -match '^Off$') { 'OK' } elseif ($Audit.BcdHypervisorLaunch -match 'Requires Admin') { 'INFO' } else { 'WARN' })

    $enabledFeatures = @($Audit.OptionalFeatures | Where-Object { $_.InstallState -eq 1 })
    if ($enabledFeatures.Count -gt 0) {
        $fNames = ($enabledFeatures | ForEach-Object { $_.Name }) -join ', '
        Write-StatusLine 'Enabled Virtualization Features' $fNames 'WARN'
    }
    else {
        Write-StatusLine 'Enabled Virtualization Features' 'None (VirtualMachinePlatform / HypervisorPlatform / WSL all disabled)' 'OK'
    }

    $wslText = if ($Audit.WslDistros.Count -gt 0) { ($Audit.WslDistros -join ', ') } else { 'None registered' }
    Write-StatusLine 'Registered WSL Distros' $wslText $(if ($Audit.WslDistros.Count -gt 0) { 'WARN' } else { 'OK' })

    Write-SectionHeader 'Type-2 Hypervisor Impact Assessment'
    if ($Audit.VBoxManagePath) {
        Write-StatusLine 'Oracle VirtualBox' "$($Audit.VBoxVersion) ($($Audit.VBoxManagePath))" 'INFO'
        Write-StatusLine 'VBox hostinfo: Unrestricted Guest' $Audit.VBoxUnrestrictedGuest $(if ($Audit.VBoxUnrestrictedGuest -eq 'yes') { 'OK' } else { 'CRIT' })
        Write-StatusLine 'VBox hostinfo: Nested HW Virt' $Audit.VBoxNestedHwVirt 'INFO'
        if ($Audit.VBoxNemSuspected) {
            Write-StatusLine 'VirtualBox Execution Mode' 'NEM / WHPX ("Green Turtle") ACTIVE - VBS/Hyper-V owns VT-x!' 'CRIT'
        }
        else {
            Write-StatusLine 'VirtualBox Execution Mode' 'Native VT-x/AMD-V available (NEM/WHPX inactive)' 'OK'
        }
    }
    else {
        Write-StatusLine 'Oracle VirtualBox' 'Not installed' 'INFO'
    }

    if ($Audit.VMwareInstalled) {
        if ($Audit.HypervisorPresent) {
            Write-StatusLine 'VMware Workstation Mode' 'Forced into UMM/WHPX mode while HypervisorPresent=True' 'CRIT'
        }
        else {
            Write-StatusLine 'VMware Workstation Mode' 'Native vmx86.sys VT-x/AMD-V available' 'OK'
        }
    }
    else {
        Write-StatusLine 'VMware Workstation' 'Not installed (Workstation 17.6+ Pro is free from Broadcom)' 'INFO'
    }

    if ($Audit.IsHomeEdition) {
        Write-Host ''
        Write-Host '[NOTE] Windows Home edition detected: full Hyper-V VM management role is absent,' -ForegroundColor Yellow
        Write-Host '       but Windows 11 Home still launches hvix64.exe whenever VBS/HVCI is active.' -ForegroundColor Yellow
    }
}

function Show-RemediationPlan {
    param([Parameter(Mandatory = $true)]$Audit)

    Write-SectionHeader 'Exact Host Remediation Commands & Manual Steps'

    if (-not $Audit.HypervisorPresent -and ($Audit.VbsStatus -eq 0) -and (-not $Audit.VBoxNemSuspected)) {
        Write-Host '[ OK ] Host already has VBS and hvix64.exe disabled. Native VT-x/AMD-V is free for VirtualBox/VMware.' -ForegroundColor Green
        return
    }

    $stepNum = 1
    Write-Host ("{0}. Windows Security GUI (verify Memory Integrity is OFF):" -f $stepNum) -ForegroundColor White
    Write-Host '   Settings -> Privacy & security -> Windows Security -> Device security ->'
    Write-Host '   Core isolation details -> Memory integrity = Off'
    Write-Host ''
    $stepNum++
    Write-Host ("{0}. Administrator PowerShell / CMD commands (applied automatically when running without -AuditOnly):" -f $stepNum) -ForegroundColor White
    Write-Host '   bcdedit /set hypervisorlaunchtype off'
    Write-Host '   reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /v EnableVirtualizationBasedSecurity /t REG_DWORD /d 0 /f'
    Write-Host '   reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /v RequirePlatformSecurityFeatures /t REG_DWORD /d 0 /f'
    Write-Host '   reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v Enabled /t REG_DWORD /d 0 /f'

    if (($Audit.RegDgLocked -eq 1) -or ($Audit.RegHvciLocked -eq 1)) {
        Write-Host ''
        Write-Host '   [WARN] UEFI Lock detected (Locked = 1). If VBS stays active after reboot,' -ForegroundColor Yellow
        Write-Host '          use Microsoft Device Guard / Credential Guard Hardware Readiness Tool' -ForegroundColor Yellow
        Write-Host '          (DG_Readiness_Tool.ps1 -Disable) to clear UEFI EFI variables.' -ForegroundColor Yellow
    }

    $enabledFeatures = @($Audit.OptionalFeatures | Where-Object { $_.InstallState -eq 1 })
    if ($enabledFeatures.Count -gt 0) {
        $stepNum++
        Write-Host ''
        Write-Host ("{0}. Optional Windows features currently enabled (pass -DisableOptionalFeatures to disable):" -f $stepNum) -ForegroundColor White
        foreach ($f in $enabledFeatures) {
            Write-Host ("   dism /Online /Disable-Feature /FeatureName:{0} /NoRestart" -f $f.Name)
        }
    }

    $stepNum++
    Write-Host ''
    Write-Host ("{0}. Reboot the host and verify native VT-x ownership:" -f $stepNum) -ForegroundColor White
    Write-Host '   .\Disable-HostVBS.ps1 -AuditOnly'
    Write-Host '   Expected: HypervisorPresent = False, VBS Status = 0, VBox Unrestricted Guest = yes'
}

function Set-RegistryDwordWithShouldProcess {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][int]$Value
    )
    $target = "$Path\$Name = $Value (REG_DWORD)"
    if ($PSCmdlet.ShouldProcess($target, 'Set Registry DWORD')) {
        if (-not (Test-Path -LiteralPath $Path)) {
            New-Item -Path $Path -Force | Out-Null
        }
        New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
        Write-StatusLine "Updated $Name" "$Path -> $Value" 'OK'
    }
}

# ==============================================================================
# Main Execution
# ==============================================================================

# Pre-import CimCmdlets with $WhatIfPreference temporarily suspended so PS 5.1 auto-loading doesn't emit noisy Set Alias WhatIf lines
$savedWhatIf = $WhatIfPreference
$WhatIfPreference = $false
try { Import-Module CimCmdlets -ErrorAction SilentlyContinue } finally { $WhatIfPreference = $savedWhatIf }

$audit = Get-HostVirtualizationAudit -VBoxPath $VBoxManagePath
Show-AuditReport -Audit $audit

if ($AuditOnly) {
    Show-RemediationPlan -Audit $audit
    Write-Host ''
    Write-Host '[INFO] -AuditOnly specified: no system files, BCD entries, or registry keys were modified.' -ForegroundColor Cyan
    exit 0
}

# Modification mode: enforce Administrator elevation (unless -WhatIf preview)
if (-not $audit.IsAdministrator) {
    if ($WhatIfPreference) {
        Write-Host ''
        Write-Host '[WARN] Running -WhatIf without Administrator elevation (live run requires Run as Administrator).' -ForegroundColor Yellow
    }
    else {
        Write-Host ''
        Write-Host '[CRIT] Administrator privileges are REQUIRED to modify BCD and DeviceGuard registry keys.' -ForegroundColor Red
        Write-Host '       Re-launch Windows PowerShell as Administrator, or run with -AuditOnly for read-only inspection.' -ForegroundColor Red
        exit 1
    }
}

# Resolve backup directory
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if ([string]::IsNullOrWhiteSpace($BackupDir)) {
    $scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    $BackupDir = Join-Path (Join-Path $scriptRoot 'backups') ("vbs-backup-$timestamp")
}

Write-SectionHeader 'Step 1: Backing Up Current BCD & Registry State'

$bcdBackupFile   = Join-Path $BackupDir 'bcd-store.bak'
$bcdTextFile     = Join-Path $BackupDir 'bcd-enum-current.txt'
$dgRegBackup     = Join-Path $BackupDir 'DeviceGuard.reg'
$lsaRegBackup    = Join-Path $BackupDir 'Lsa.reg'
$auditJsonBackup = Join-Path $BackupDir 'pre-change-audit.json'

if ($PSCmdlet.ShouldProcess($BackupDir, 'Create backup directory and export BCD + DeviceGuard/LSA registry keys')) {
    New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null

    # Save audit snapshot
    $audit | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $auditJsonBackup -Encoding UTF8
    Write-StatusLine 'Saved pre-change audit JSON' $auditJsonBackup 'OK'

    # Export BCD store and text enum
    $bcdExportOut = & bcdedit.exe /export $bcdBackupFile 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to export BCD store to '$bcdBackupFile': $bcdExportOut"
    }
    & bcdedit.exe /enum '{current}' | Out-File -LiteralPath $bcdTextFile -Encoding UTF8
    Write-StatusLine 'Exported BCD binary backup' $bcdBackupFile 'OK'

    # Export DeviceGuard registry tree if present
    if (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard') {
        $regOut = & reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard' $dgRegBackup /y 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to export DeviceGuard registry key: $regOut"
        }
        Write-StatusLine 'Exported DeviceGuard registry' $dgRegBackup 'OK'
    }

    # Export LSA registry tree if present
    if (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa') {
        $lsaOut = & reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' $lsaRegBackup /y 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
            Write-StatusLine 'Exported LSA registry' "Warning: $lsaOut" 'WARN'
        }
        else {
            Write-StatusLine 'Exported LSA registry' $lsaRegBackup 'OK'
        }
    }
}

Write-SectionHeader 'Step 2: Applying VBS / HVCI / Hypervisor Launch Remediation'

# 1. Disable hypervisor launch in BCD
if ($PSCmdlet.ShouldProcess('BCD {current} hypervisorlaunchtype = off', 'Execute bcdedit /set hypervisorlaunchtype off')) {
    $setOut = & bcdedit.exe /set hypervisorlaunchtype off 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        throw "bcdedit /set hypervisorlaunchtype off failed (exit $LASTEXITCODE): $setOut"
    }
    Write-StatusLine 'BCD hypervisorlaunchtype' 'Set to off' 'OK'
}

# 2. DeviceGuard & HVCI registry keys
$dgKey   = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'
$hvciKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'

Set-RegistryDwordWithShouldProcess -Path $dgKey   -Name 'EnableVirtualizationBasedSecurity' -Value 0
Set-RegistryDwordWithShouldProcess -Path $dgKey   -Name 'RequirePlatformSecurityFeatures'   -Value 0
Set-RegistryDwordWithShouldProcess -Path $hvciKey -Name 'Enabled'                           -Value 0

if ($audit.RegDgLocked -eq 1) {
    Set-RegistryDwordWithShouldProcess -Path $dgKey -Name 'Locked' -Value 0
}
if ($audit.RegHvciLocked -eq 1) {
    Set-RegistryDwordWithShouldProcess -Path $hvciKey -Name 'Locked' -Value 0
}

# 3. Optional Credential Guard disable
if ($DisableCredentialGuard) {
    Set-RegistryDwordWithShouldProcess -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'LsaCfgFlags' -Value 0
}

# 4. Optional Windows virtualization features disable
if ($DisableOptionalFeatures) {
    $enabledFeats = @($audit.OptionalFeatures | Where-Object { $_.InstallState -eq 1 })
    foreach ($feat in $enabledFeats) {
        if ($PSCmdlet.ShouldProcess($feat.Name, 'Disable Windows Optional Feature (dism /NoRestart)')) {
            $dismOut = & dism.exe /Online /Disable-Feature "/FeatureName:$($feat.Name)" /NoRestart 2>&1 | Out-String
            if (($LASTEXITCODE -ne 0) -and ($LASTEXITCODE -ne 3010)) {
                Write-StatusLine "Disable feature $($feat.Name)" "Failed (exit $LASTEXITCODE): $dismOut" 'WARN'
            }
            else {
                Write-StatusLine "Disable feature $($feat.Name)" 'Disabled (reboot required)' 'OK'
            }
        }
    }
}

Write-SectionHeader 'Step 3: Next Steps & Rollback Instructions'
Write-Host '1. REBOOT your Windows host now for the BCD and DeviceGuard changes to take effect.' -ForegroundColor Yellow
Write-Host '2. After reboot, verify native VT-x mode with:' -ForegroundColor White
Write-Host '   .\Disable-HostVBS.ps1 -AuditOnly'
Write-Host ''
Write-Host 'To ROLL BACK and re-enable VBS / Hypervisor later (as Administrator):' -ForegroundColor Cyan
Write-Host ("   bcdedit /import `"{0}`"" -f $bcdBackupFile)
Write-Host ("   reg import `"{0}`"" -f $dgRegBackup)
Write-Host '   # Or explicitly: bcdedit /set hypervisorlaunchtype auto'
Write-Host '   # Then reboot.'
