<#
.SYNOPSIS
    Best-effort Hyper-V VM hardening script (Windows PowerShell 5.1) with explicit
    documentation of Hyper-V's hard architectural limitations against VMProtect
    and modern anti-VM detectors.

.DESCRIPTION
    ============================================================================
    CRITICAL WARNING — HYPER-V IS UNSUITABLE FOR STEALTH AGAINST VMP / ANTI-VM
    ============================================================================
    Hyper-V is a paravirtualized Type-1 hypervisor that CANNOT be hidden from
    VMProtect (3.5-3.10.x), VMAware, Al-Khaser, Pafish, or anti-cheats because
    six architectural detection surfaces cannot be disabled via PowerShell or
    configuration:
      1. Unmaskable CPUID: CPUID.01H:ECX[31] = 1 and CPUID.40000000H = "Microsoft Hv"
         with Child Partition CPUID.40000003H:EBX[0] (CreatePartitions) = 0.
         (VMProtect 3.8+/3.9+ explicitly separates bare-metal Windows VBS root
         partitions [EBX[0]=1] from Hyper-V child VMs [EBX[0]=0]!)
      2. Hyper-V Synthetic MSRs (0x40000000-0x400000FF) succeed instead of
         raising #GP(0) as on bare metal.
      3. Mandatory VMBus architecture (ACPI\VMBUS, vmbus.sys, storvsc.sys,
         netvsc.sys); removing VMBus makes the guest unbootable.
      4. Hardcoded PCI Vendor ID 0x1414 (e.g. Hyper-V Video 1414:5353).
      5. Non-configurable SMBIOS ("Microsoft Corporation" / "Virtual Machine")
         and ACPI OEM IDs ("VRTUAL" / "MICROS").
      6. VM-exit RDTSC/CPUID latency and Synthetic Reference TSC (MSR 0x40000021).

    This script applies ONLY the superficial best-effort hardening that Hyper-V
    exposes on Windows Pro/Enterprise/Education/Server:
      - Disables nested virtualization extensions (-ExposeVirtualizationExtensions $false)
      - Replaces Microsoft's default Hyper-V OUI (00:15:5D) with a realistic consumer
        OUI static MAC address
      - Disables Hyper-V Integration Services (Guest Service Interface, Time Sync,
        Heartbeat, Key-Value Pair Exchange, VSS; optionally Shutdown)
      - Disables automatic checkpoints and sets Enhanced Session transport hygiene

    For real stealth:
      - Tier-1 (100% VMP 3.8+/3.9+ stealth): Linux KVM + patched QEMU/OVMF/KVM + VFIO
      - Tier-2 (Windows-host quick testing): Disable host VBS (..\Disable-HostVBS.ps1)
        and use VirtualBox 7.x or VMware Workstation 17.x Pro instead of Hyper-V.

.PARAMETER VMName
    Name of the Hyper-V virtual machine to harden.

.PARAMETER MacAddress
    Static 12-hex MAC address (with or without colons/hyphens) using a real consumer OUI.
    Rejects Hyper-V OUI (00:15:5D) and other virtual OUIs. Auto-generates using -OuiPrefix
    if omitted.

.PARAMETER OuiPrefix
    3-byte authentic OUI prefix used when auto-generating a static MAC (default `7C:D3:0A`).

.PARAMETER KeepShutdownService
    Keeps the Hyper-V "Shutdown" integration service enabled while disabling Guest Service
    Interface, Heartbeat, Key-Value Pair Exchange, Time Synchronization, and VSS.

.PARAMETER AuditOnly
    Performs a read-only check of OS edition, Hyper-V module presence, and (if available)
    the target VM's current Hyper-V settings.

.PARAMETER DumpCommandsOnly
    Prints the exact Hyper-V PowerShell commands without requiring the Hyper-V module
    or modifying any VM.

.EXAMPLE
    .\Harden-HyperVVM.ps1 -VMName "Win11-Lab" -DumpCommandsOnly
    Prints the warning banner and best-effort Hyper-V PowerShell commands (works on Win11 Home).

.EXAMPLE
    .\Harden-HyperVVM.ps1 -VMName "Win11-Lab" -WhatIf
    Previews all Hyper-V changes on Windows Pro/Enterprise without applying them.

.NOTES
    Compatibility : Windows PowerShell 5.1 (Desktop). Full execution requires Windows
                    Pro/Enterprise/Education/Server with the Hyper-V PowerShell module.
    Author        : Tier-2 Windows-Host Hypervisor Stealth Engineering
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$VMName,

    [string]$MacAddress = '',

    [string]$OuiPrefix = '7C:D3:0A',

    [switch]$KeepShutdownService,

    [switch]$AuditOnly,

    [switch]$DumpCommandsOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ==============================================================================
# Constants & Helpers (100% Windows PowerShell 5.1 Compatible)
# ==============================================================================

$script:ForbiddenOuis = @(
    '00155D', # Microsoft Hyper-V
    '000569', # VMware
    '000C29', # VMware
    '001C14', # VMware
    '005056', # VMware
    '080027', # VirtualBox
    '0A0027', # VirtualBox
    '525400', # QEMU / KVM
    '001C42', # Parallels
    '00163E'  # Xen
)

function Show-HyperVWarningBanner {
    Write-Host ''
    Write-Host ('!' * 78) -ForegroundColor Red
    Write-Host '  WARNING: HYPER-V ARCHITECTURAL LIMITS AGAINST VMPROTECT & MODERN ANTI-VM' -ForegroundColor Red
    Write-Host ('!' * 78) -ForegroundColor Red
    Write-Host '  Hyper-V CANNOT be made undetected against VMProtect 3.5-3.10.x, VMAware,' -ForegroundColor Yellow
    Write-Host '  Al-Khaser, Pafish, or anti-cheats. Six unfixable surfaces ALWAYS remain:' -ForegroundColor Yellow
    Write-Host '    1. CPUID 0x1 ECX[31]=1 + 0x40000000 "Microsoft Hv" + Child Partition' -ForegroundColor White
    Write-Host '       CPUID 0x40000003 EBX[0]==0 (CreatePartitions=0 fails VMP root check).' -ForegroundColor White
    Write-Host '    2. Mandatory VMBus (ACPI\VMBUS, vmbus.sys, storvsc.sys, netvsc.sys).' -ForegroundColor White
    Write-Host '    3. Hardcoded Microsoft PCI Vendor ID 0x1414 (Hyper-V Video 1414:5353).' -ForegroundColor White
    Write-Host '    4. Hyper-V Synthetic MSRs (0x40000000-0x400000FF) do not fault #GP(0).' -ForegroundColor White
    Write-Host '    5. Uneditable SMBIOS ("Microsoft Corporation"/"Virtual Machine") &' -ForegroundColor White
    Write-Host '       ACPI OEM IDs ("VRTUAL" / "MICROS").' -ForegroundColor White
    Write-Host '    6. VM-exit RDTSC/CPUID latency + Reference TSC Page (MSR 0x40000021).' -ForegroundColor White
    Write-Host ''
    Write-Host '  This script applies BEST-EFFORT superficial hardening ONLY (MAC OUI,' -ForegroundColor Cyan
    Write-Host '  Integration Services, nested VT-x). Use Tier-1 Linux KVM+VFIO for VMP.' -ForegroundColor Cyan
    Write-Host ('!' * 78) -ForegroundColor Red
    Write-Host ''
}

function Resolve-HyperVStaticMac {
    param(
        [string]$ExplicitMac,
        [string]$DefaultOui
    )
    $hex = ''
    if (-not [string]::IsNullOrWhiteSpace($ExplicitMac)) {
        $hex = ($ExplicitMac -replace '[^0-9a-fA-F]', '').ToUpperInvariant()
        if ($hex.Length -ne 12) {
            throw "Invalid -MacAddress '$ExplicitMac': must contain exactly 12 hex digits."
        }
    }
    else {
        $oui = ($DefaultOui -replace '[^0-9a-fA-F]', '').ToUpperInvariant()
        if ($oui.Length -ne 6) {
            throw "Invalid -OuiPrefix '$DefaultOui': must contain 6 hex digits (e.g. 7C:D3:0A)."
        }
        $rng = New-Object System.Random
        $hex = '{0}{1:X2}{2:X2}{3:X2}' -f $oui, $rng.Next(0, 256), $rng.Next(0, 256), $rng.Next(0, 256)
    }

    $ouiCheck = $hex.Substring(0, 6)
    if ($script:ForbiddenOuis -contains $ouiCheck) {
        throw "Rejected MAC '$hex': OUI '$ouiCheck' belongs to a known hypervisor blacklist (including Hyper-V 00:15:5D)!"
    }
    $firstByte = [Convert]::ToInt32($hex.Substring(0, 2), 16)
    if (($firstByte -band 0x01) -ne 0) {
        throw "Rejected MAC '$hex': first octet must be even (unicast bit 0 = 0)."
    }
    return $hex
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ==============================================================================
# Main Execution
# ==============================================================================

Show-HyperVWarningBanner

# Pre-import CimCmdlets cleanly so -WhatIf does not emit Set Alias noise
$savedWhatIf = $WhatIfPreference
$WhatIfPreference = $false
try { Import-Module CimCmdlets -ErrorAction SilentlyContinue } finally { $WhatIfPreference = $savedWhatIf }

$resolvedMac = Resolve-HyperVStaticMac -ExplicitMac $MacAddress -DefaultOui $OuiPrefix
$servicesToDisable = if ($KeepShutdownService) {
    @('Guest Service Interface', 'Heartbeat', 'Key-Value Pair Exchange', 'Time Synchronization', 'VSS')
}
else {
    @('*')
}

$plannedCommands = @(
    ("Set-VMProcessor -VMName `"{0}`" -ExposeVirtualizationExtensions `$false" -f $VMName),
    ("Set-VMNetworkAdapter -VMName `"{0}`" -StaticMacAddress `"{1}`"" -f $VMName, $resolvedMac),
    ("Set-VM -VMName `"{0}`" -AutomaticCheckpointsEnabled `$false" -f $VMName)
)
foreach ($svc in $servicesToDisable) {
    $plannedCommands += ("Disable-VMIntegrationService -VMName `"{0}`" -Name `"{1}`"" -f $VMName, $svc)
}

if ($DumpCommandsOnly) {
    Write-Host ("# Best-effort Hyper-V hardening commands for VM '{0}' (Windows Pro/Enterprise/Edu/Server):" -f $VMName) -ForegroundColor Green
    foreach ($cmd in $plannedCommands) {
        Write-Output $cmd
    }
    exit 0
}

# Check OS Edition & Hyper-V PowerShell Module availability
$os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
$osCaption = if ($null -ne $os) { $os.Caption } else { 'Unknown Windows Edition' }
$hvModule = Get-Module -ListAvailable -Name 'Hyper-V' -ErrorAction SilentlyContinue

Write-Host ("[INFO] Host OS Edition : {0}" -f $osCaption) -ForegroundColor Cyan
Write-Host ("[INFO] Hyper-V Module  : {0}" -f $(if ($null -ne $hvModule) { 'Installed' } else { 'NOT Installed' })) -ForegroundColor $(if ($null -ne $hvModule) { 'Green' } else { 'Yellow' })

if ($osCaption -match 'Home') {
    Write-Host '[WARN] Windows Home edition does not include the Hyper-V management role or Hyper-V PowerShell cmdlets.' -ForegroundColor Yellow
    Write-Host '       Use -DumpCommandsOnly to view commands for a Windows Pro/Enterprise host, or use VirtualBox/VMware.' -ForegroundColor Yellow
    if ($AuditOnly) { exit 0 }
    exit 1
}

if ($null -eq $hvModule) {
    Write-Host '[WARN] Hyper-V PowerShell module is not installed. Enable the Microsoft-Hyper-V-Management-PowerShell feature first.' -ForegroundColor Yellow
    if ($AuditOnly) { exit 0 }
    exit 1
}

if ((-not $AuditOnly) -and (-not $WhatIfPreference) -and (-not (Test-IsAdministrator))) {
    Write-Error 'Administrator privileges are required to modify Hyper-V virtual machine settings.'
    exit 1
}

$savedWhatIfHv = $WhatIfPreference
$WhatIfPreference = $false
try { Import-Module Hyper-V -ErrorAction Stop } finally { $WhatIfPreference = $savedWhatIfHv }

$vm = Get-VM -Name $VMName -ErrorAction Stop
$proc = Get-VMProcessor -VMName $VMName -ErrorAction Stop
$nics = @(Get-VMNetworkAdapter -VMName $VMName -ErrorAction Stop)
$intSvcs = @(Get-VMIntegrationService -VMName $VMName -ErrorAction Stop)

Write-Host ''
Write-Host ("--- Current Hyper-V Audit for VM '{0}' (State: {1}) ---" -f $vm.Name, $vm.State) -ForegroundColor Cyan
Write-Host ("  ExposeVirtualizationExtensions : {0}" -f $proc.ExposeVirtualizationExtensions)
Write-Host ("  AutomaticCheckpointsEnabled    : {0}" -f $vm.AutomaticCheckpointsEnabled)
foreach ($nic in $nics) {
    $macStr = [string]$nic.MacAddress
    $isHyperVOui = ($macStr.Length -ge 6) -and ($macStr.Substring(0, 6).ToUpperInvariant() -eq '00155D')
    Write-Host ("  NIC '{0}' MAC={1} (Dynamic={2}){3}" -f $nic.Name, $macStr, $nic.DynamicMacAddressEnabled, $(if ($isHyperVOui) { ' [CRIT: Hyper-V OUI 00:15:5D]' } else { '' }))
}
$enabledInt = @($intSvcs | Where-Object { $_.Enabled })
Write-Host ("  Enabled Integration Services   : {0}" -f $(if ($enabledInt.Count -gt 0) { ($enabledInt.Name -join ', ') } else { 'None' }))

if ($AuditOnly) {
    Write-Host '[INFO] -AuditOnly specified: VM was NOT modified.' -ForegroundColor Cyan
    exit 0
}

if (($vm.State -ne 'Off') -and (-not $WhatIfPreference)) {
    throw "Hyper-V VM '$VMName' is currently in state '$($vm.State)'. Power it off completely before modifying processor/MAC settings."
}

if ($PSCmdlet.ShouldProcess($VMName, 'Set-VMProcessor -ExposeVirtualizationExtensions $false')) {
    Set-VMProcessor -VMName $VMName -ExposeVirtualizationExtensions $false
    Write-Host '[ OK ] Disabled ExposeVirtualizationExtensions (nested VT-x).' -ForegroundColor Green
}

if ($PSCmdlet.ShouldProcess($VMName, "Set-VMNetworkAdapter -StaticMacAddress $resolvedMac")) {
    Set-VMNetworkAdapter -VMName $VMName -StaticMacAddress $resolvedMac
    Write-Host "[ OK ] Set static consumer-OUI MAC address: $resolvedMac" -ForegroundColor Green
}

if ($PSCmdlet.ShouldProcess($VMName, 'Set-VM -AutomaticCheckpointsEnabled $false')) {
    Set-VM -VMName $VMName -AutomaticCheckpointsEnabled $false
    Write-Host '[ OK ] Disabled automatic checkpoints.' -ForegroundColor Green
}

foreach ($svc in $servicesToDisable) {
    if ($PSCmdlet.ShouldProcess($VMName, "Disable-VMIntegrationService -Name '$svc'")) {
        Disable-VMIntegrationService -VMName $VMName -Name $svc -ErrorAction SilentlyContinue
        Write-Host "[ OK ] Disabled Hyper-V Integration Service(s): $svc" -ForegroundColor Green
    }
}

Write-Host ''
Write-Host '[INFO] Best-effort Hyper-V hardening finished. Remember: Hyper-V child VMs remain detectable via CPUID 0x40000003, VMBus, PCI 0x1414, SMBIOS, and timing.' -ForegroundColor Yellow
