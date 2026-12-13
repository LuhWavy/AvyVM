<#
.SYNOPSIS
    Runs the native C++20 vm-audit.exe suite plus PowerShell WMI/VBS/SetupAPI/DriverStore checks.
.DESCRIPTION
    Windows PowerShell 5.1 compatible unified anti-VM & VMProtect audit wrapper.
    Automatically invokes verification\build.ps1 if verification\build\vm-audit.exe is missing.
#>
[CmdletBinding()]
param(
    [switch]$Json,
    [switch]$VerboseReport,
    [switch]$VmpOnly,
    [switch]$Rebuild
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BuildPs1  = Join-Path $ScriptDir 'build.ps1'
$ExePath   = Join-Path $ScriptDir 'build\vm-audit.exe'

if ($Rebuild -or (-not (Test-Path -LiteralPath $ExePath))) {
    if (-not $Json) {
        Write-Host "[Run-VMAudit] Building vm-audit.exe..." -ForegroundColor Cyan
    }
    if ($Json) {
        $null = & $BuildPs1 2>&1
    } else {
        & $BuildPs1
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Error "[Run-VMAudit] Failed to build vm-audit.exe (exit $LASTEXITCODE)."
        exit 1
    }
}

# Run native C++20 benchmark in JSON mode to combine cleanly with PS checks
$NativeArgs = @('--json')
if ($VmpOnly) {
    $NativeArgs += '--vmp-only'
}

$NativeJsonRaw = & $ExePath @NativeArgs
$NativeExit = $LASTEXITCODE
if ($NativeExit -ne 0 -and $NativeExit -ne 2) {
    Write-Error "[Run-VMAudit] vm-audit.exe failed unexpectedly with exit code $NativeExit."
    exit 1
}

$NativeData = ($NativeJsonRaw -join "`n") | ConvertFrom-Json

function New-PsCheck {
    param(
        [string]$Id,
        [string]$Category,
        [string]$Name,
        [string]$Severity,
        [bool]$VmpRelevant,
        [string]$Detail,
        [string]$Remediation = ''
    )
    return [PSCustomObject]@{
        id           = $Id
        category     = $Category
        name         = $Name
        severity     = $Severity
        vmp_relevant = $VmpRelevant
        detected     = ($Severity -eq 'HARD_VM_DETECT')
        detail       = $Detail
        remediation  = $Remediation
    }
}

$PsChecks = New-Object System.Collections.Generic.List[object]

# --- PS-01: WMI Hardware Identity (ComputerSystem, BIOS, BaseBoard, Video, Disk) ---
try {
    $cs    = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $bios  = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
    $board = Get-CimInstance -ClassName Win32_BaseBoard -ErrorAction Stop
    $gpus  = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction SilentlyContinue)
    $disks = @(Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction SilentlyContinue)

    $vmPatterns = @('QEMU', 'BOCHS', 'VMware', 'VirtualBox', 'VBOX', 'innotek', 'Red Hat', 'VirtIO', 'KVM', 'OVMF', 'EDK II', 'Parallels', 'Xen', 'Virtual Machine', 'VRTUAL')
    $hits = New-Object System.Collections.Generic.List[string]

    $fields = @{
        'CS.Manufacturer'  = [string]$cs.Manufacturer
        'CS.Model'         = [string]$cs.Model
        'BIOS.Manufacturer'= [string]$bios.Manufacturer
        'BIOS.Version'     = [string]$bios.SMBIOSBIOSVersion
        'Board.Mfg'        = [string]$board.Manufacturer
        'Board.Product'    = [string]$board.Product
    }
    foreach ($k in $fields.Keys) {
        $v = $fields[$k]
        foreach ($pat in $vmPatterns) {
            if ($v -and ($v.IndexOf($pat, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)) {
                $hits.Add("$k='$v'")
                break
            }
        }
    }
    foreach ($g in $gpus) {
        $gn = [string]$g.Name
        $gp = [string]$g.PNPDeviceID
        if ($gp -match 'VEN_(15AD|80EE|1234|1AF4|1B36|1AB8|5853)' -or $gn -match 'VMware|VirtualBox|QXL|Bochs|VirtIO|Red Hat') {
            $hits.Add("GPU='$gn' ($gp)")
        }
    }
    foreach ($dk in $disks) {
        $dm = [string]$dk.Model
        if ($dm -match 'QEMU|VBOX|VMware|VirtIO|Msft Virtual') {
            $hits.Add("Disk='$dm'")
        }
    }

    $wmiSummary = "System='{0} {1}', BIOS='{2} {3}', Board='{4} {5}', GPUs={6}, Disks={7}" -f `
        $cs.Manufacturer, $cs.Model, $bios.Manufacturer, $bios.SMBIOSBIOSVersion, `
        $board.Manufacturer, $board.Product, $gpus.Count, $disks.Count

    if ($hits.Count -gt 0) {
        $PsChecks.Add((New-PsCheck -Id 'PS-01' -Category 'WMI/PS' -Name 'WMI Hardware Identity (CS/BIOS/Board/GPU/Disk)' `
            -Severity 'HARD_VM_DETECT' -VmpRelevant $true `
            -Detail ($wmiSummary + '; VM HITS: ' + ($hits -join '; ')) `
            -Remediation 'Sanitize SMBIOS/ACPI/PCI at hypervisor/firmware layer; WMI mirrors firmware & PnP state.'))
    } else {
        $PsChecks.Add((New-PsCheck -Id 'PS-01' -Category 'WMI/PS' -Name 'WMI Hardware Identity (CS/BIOS/Board/GPU/Disk)' `
            -Severity 'PASS' -VmpRelevant $true -Detail ($wmiSummary + ' -- clean.')))
    }
} catch {
    $PsChecks.Add((New-PsCheck -Id 'PS-01' -Category 'WMI/PS' -Name 'WMI Hardware Identity (CS/BIOS/Board/GPU/Disk)' `
        -Severity 'INFO' -VmpRelevant $true -Detail ("WMI query error: " + $_.Exception.Message)))
}

# --- PS-02: VBS / DeviceGuard / HVCI Posture ---
try {
    $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
    $vbsStatus = [int]$dg.VirtualizationBasedSecurityStatus
    $vbsText = switch ($vbsStatus) {
        0 { 'Not Enabled (0)' }
        1 { 'Enabled, Not Running (1)' }
        2 { 'Running (2)' }
        default { "Unknown ($vbsStatus)" }
    }
    $hvciReg = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -Name 'Enabled' -ErrorAction SilentlyContinue
    $hvciVal = if ($null -ne $hvciReg) { $hvciReg.Enabled } else { 'N/A' }
    $csHv = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).HypervisorPresent

    $detail = "VBS=$vbsText, HVCI.Enabled=$hvciVal, Win32_ComputerSystem.HypervisorPresent=$csHv"
    if ($vbsStatus -eq 2 -and $NativeData.host_profile.host_vbs_root) {
        $PsChecks.Add((New-PsCheck -Id 'PS-02' -Category 'WMI/PS' -Name 'Windows VBS / HVCI / DeviceGuard Posture' `
            -Severity 'SOFT_WARNING' -VmpRelevant $true `
            -Detail ($detail + ' -- VBS active on physical host root partition (forces VirtualBox NEM / VMware WHPX mode).') `
            -Remediation 'Disable VBS before Tier-2 hypervisor testing: bcdedit /set hypervisorlaunchtype off'))
    } elseif ($vbsStatus -eq 2) {
        $PsChecks.Add((New-PsCheck -Id 'PS-02' -Category 'WMI/PS' -Name 'Windows VBS / HVCI / DeviceGuard Posture' `
            -Severity 'SOFT_WARNING' -VmpRelevant $true `
            -Detail ($detail + ' -- VBS running inside guest turns guest into nested L1 hypervisor!') `
            -Remediation 'Disable VBS/HVCI inside guest OS and disable nested vmx/svm in hypervisor config.'))
    } else {
        $PsChecks.Add((New-PsCheck -Id 'PS-02' -Category 'WMI/PS' -Name 'Windows VBS / HVCI / DeviceGuard Posture' `
            -Severity 'PASS' -VmpRelevant $true -Detail ($detail + ' -- clean native Ring-0 execution.')))
    }
} catch {
    $PsChecks.Add((New-PsCheck -Id 'PS-02' -Category 'WMI/PS' -Name 'Windows VBS / HVCI / DeviceGuard Posture' `
        -Severity 'INFO' -VmpRelevant $true -Detail ("DeviceGuard unavailable: " + $_.Exception.Message)))
}

# --- PS-03: WMI Physical Sensors & Cache Telemetry ---
if (-not $VmpOnly) {
    try {
        $caches = @(Get-CimInstance -ClassName Win32_CacheMemory -ErrorAction SilentlyContinue)
        $fans   = @(Get-CimInstance -ClassName Win32_Fan -ErrorAction SilentlyContinue)
        $temps  = @(Get-CimInstance -ClassName Win32_TemperatureProbe -ErrorAction SilentlyContinue)
        $thermalCount = 'N/A (requires elevation)'
        try {
            $tz = @(Get-CimInstance -Namespace 'root\wmi' -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop)
            $thermalCount = [string]$tz.Count
        } catch {
            # Standard non-admin users receive Access Denied on root\wmi MSAcpi_ThermalZoneTemperature
        }
        $detail = "Win32_CacheMemory=$($caches.Count), Win32_Fan=$($fans.Count), Win32_TemperatureProbe=$($temps.Count), MSAcpi_ThermalZone=$thermalCount"
        if ($caches.Count -eq 0) {
            $PsChecks.Add((New-PsCheck -Id 'PS-03' -Category 'WMI/PS' -Name 'WMI Hardware Telemetry & Cache Objects' `
                -Severity 'SOFT_WARNING' -VmpRelevant $false -Detail ($detail + ' -- Win32_CacheMemory empty (common in unpatched VMs).') `
                -Remediation 'Enable <cache mode="passthrough"/> and ensure SMBIOS Type 7 cache structures are exposed.'))
        } else {
            $PsChecks.Add((New-PsCheck -Id 'PS-03' -Category 'WMI/PS' -Name 'WMI Hardware Telemetry & Cache Objects' `
                -Severity 'PASS' -VmpRelevant $false -Detail $detail))
        }
    } catch {
        $PsChecks.Add((New-PsCheck -Id 'PS-03' -Category 'WMI/PS' -Name 'WMI Hardware Telemetry & Cache Objects' `
            -Severity 'INFO' -VmpRelevant $false -Detail ("Sensor query error: " + $_.Exception.Message)))
    }
}

# --- PS-04: DriverStore & SetupAPI Historical Guest Driver Traces ---
try {
    # Third-party guest-only driver packages (excludes Windows 11 inbox pvscsii.inf / vmxnet3.inf and VirtualBox host VBoxSup/VBoxNet*)
    $guestPkgPatterns = @('viostor', 'vioscsi', 'netkvm', 'balloon', 'vioserial', 'qemufwcfg', 'pvpanic', 'qxldod', 'vboxguest', 'vboxmouse', 'vboxsf', 'vboxvideo', 'vboxwddm', 'vm3dmp', 'vmmouse', 'vmhgfs', 'vmci')
    $driverStorePath = Join-Path $env:SystemRoot 'System32\DriverStore\FileRepository'
    $pkgHits = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath $driverStorePath) {
        $dirs = Get-ChildItem -LiteralPath $driverStorePath -Directory -ErrorAction SilentlyContinue
        foreach ($d in $dirs) {
            $dn = $d.Name.ToLowerInvariant()
            foreach ($p in $guestPkgPatterns) {
                if ($dn.StartsWith($p)) {
                    $pkgHits.Add($d.Name)
                    break
                }
            }
        }
    }

    $setupLogPath = Join-Path $env:SystemRoot 'INF\setupapi.dev.log'
    $setupHits = New-Object System.Collections.Generic.List[string]
    $setupNote = 'not readable'
    if (Test-Path -LiteralPath $setupLogPath) {
        $setupNote = 'scanned'
        # Match guest-only PCI/driver signatures (explicitly excluding host VBoxSup/VBoxNetAdp)
        $matches = Select-String -LiteralPath $setupLogPath -Pattern 'VEN_1AF4|VEN_1B36|VEN_15AD|VEN_80EE|VBoxGuest|vm3dmp|viostor|vioscsi|netkvm|QEMU HARDDISK' -ErrorAction SilentlyContinue | Select-Object -First 5
        foreach ($m in $matches) {
            $line = $m.Line.Trim()
            if ($line.Length -gt 80) { $line = $line.Substring(0, 77) + '...' }
            $setupHits.Add($line)
        }
    }

    $detail = "DriverStore guest packages=$($pkgHits.Count); setupapi.dev.log ($setupNote) guest hits=$($setupHits.Count)"
    if ($pkgHits.Count -gt 0 -or $setupHits.Count -gt 0) {
        $allHits = @()
        if ($pkgHits.Count -gt 0) { $allHits += ('DriverStore: ' + ($pkgHits -join ', ')) }
        if ($setupHits.Count -gt 0) { $allHits += ('SetupAPI: ' + ($setupHits -join ' | ')) }
        $PsChecks.Add((New-PsCheck -Id 'PS-04' -Category 'WMI/PS' -Name 'DriverStore & SetupAPI Historical Guest Traces' `
            -Severity 'HARD_VM_DETECT' -VmpRelevant $false `
            -Detail ($detail + ' -> ' + ($allHits -join '; ')) `
            -Remediation 'Perform a clean Windows installation after finalizing hardened hypervisor/VFIO hardware (never install guest additions/VirtIO).'))
    } else {
        $PsChecks.Add((New-PsCheck -Id 'PS-04' -Category 'WMI/PS' -Name 'DriverStore & SetupAPI Historical Guest Traces' `
            -Severity 'PASS' -VmpRelevant $false -Detail ($detail + ' -- zero historical guest VM driver traces.')))
    }
} catch {
    $PsChecks.Add((New-PsCheck -Id 'PS-04' -Category 'WMI/PS' -Name 'DriverStore & SetupAPI Historical Guest Traces' `
        -Severity 'INFO' -VmpRelevant $false -Detail ("DriverStore/SetupAPI check error: " + $_.Exception.Message)))
}

# Combine native + PowerShell checks
$AllChecks = New-Object System.Collections.Generic.List[object]
foreach ($c in $NativeData.checks) { $AllChecks.Add($c) }
foreach ($c in $PsChecks) {
    if ((-not $VmpOnly) -or $c.vmp_relevant) {
        $AllChecks.Add($c)
    }
}

# Recompute unified summary
$hardTotal = 0; $warnTotal = 0; $infoTotal = 0; $passTotal = 0
$vmpHard = 0; $vmpWarn = 0; $vmpTotal = 0
$score = 100
foreach ($c in $AllChecks) {
    if ($c.vmp_relevant) { $vmpTotal++ }
    switch ($c.severity) {
        'PASS'           { $passTotal++ }
        'INFO'           { $infoTotal++ }
        'SOFT_WARNING'   { $warnTotal++; if ($c.vmp_relevant) { $vmpWarn++ }; $score -= 2 }
        'HARD_VM_DETECT' { $hardTotal++; if ($c.vmp_relevant) { $vmpHard++; $score -= 15 } else { $score -= 10 } }
    }
}
if ($score -lt 0) { $score = 0 }
$vmpPass = ($vmpHard -eq 0)
$genPass = ($hardTotal -eq 0)

$unifiedVerdict = if ($vmpPass -and $genPass) {
    if ($NativeData.host_profile.host_vbs_root) { 'BARE-METAL PASS (HOST VBS/HYPER-V ROOT PARTITION ACTIVE)' }
    else { 'STEALTH PASS (BARE-METAL PARITY)' }
} elseif (-not $vmpPass) {
    'VM DETECTED (VMP & GENERAL ANTI-VM FAIL)'
} else {
    'PARTIAL STEALTH (VMP PASS, GENERAL ANTI-VM FAIL)'
}

$UnifiedReport = [PSCustomObject]@{
    schema_version = '1.0'
    tool           = 'Run-VMAudit.ps1 + vm-audit.exe'
    host_profile   = $NativeData.host_profile
    summary        = [PSCustomObject]@{
        stealth_score      = $score
        vmp_verdict        = if ($vmpPass) { 'PASS' } else { 'FAIL' }
        general_verdict    = if ($genPass) { 'PASS' } else { 'FAIL' }
        verdict            = $unifiedVerdict
        total_checks       = $AllChecks.Count
        pass_count         = $passTotal
        info_count         = $infoTotal
        soft_warning_count = $warnTotal
        hard_detect_count  = $hardTotal
        vmp_total          = $vmpTotal
        vmp_hard_detects   = $vmpHard
        vmp_soft_warnings  = $vmpWarn
    }
    checks         = $AllChecks.ToArray()
}

if ($Json) {
    $UnifiedReport | ConvertTo-Json -Depth 6
    exit $(if ($hardTotal -eq 0) { 0 } else { 2 })
}

# Pretty unified console table
Write-Host "========================================================================================" -ForegroundColor Cyan
Write-Host "  UNIFIED VM-AUDIT REPORT (Native C++20 vm-audit.exe + PowerShell WMI/VBS/SetupAPI)" -ForegroundColor Cyan
Write-Host "========================================================================================" -ForegroundColor Cyan
Write-Host ("  CPU        : {0} ({1})" -f $NativeData.host_profile.cpu_brand, $NativeData.host_profile.cpu_vendor)
Write-Host ("  HV Bit     : {0}  |  HV Vendor: {1}  |  Host VBS Root: {2}" -f `
    $NativeData.host_profile.hypervisor_bit, `
    $(if ($NativeData.host_profile.hv_vendor) { $NativeData.host_profile.hv_vendor } else { '<none>' }), `
    $(if ($NativeData.host_profile.host_vbs_root) { 'YES (VMP-Exempt)' } else { 'NO' }))
Write-Host ""
Write-Host ("{0,-10}{1,-14}{2,-11}{3,-6}{4}" -f 'ID', 'CATEGORY', 'STATUS', 'VMP', 'CHECK') -ForegroundColor White
Write-Host ('-' * 88)

foreach ($c in $AllChecks) {
    $badge = '[PASS]'; $color = 'Green'
    switch ($c.severity) {
        'PASS'           { $badge = '[PASS]'; $color = 'Green' }
        'INFO'           { $badge = '[INFO]'; $color = 'Cyan' }
        'SOFT_WARNING'   { $badge = '[WARN]'; $color = 'Yellow' }
        'HARD_VM_DETECT' { $badge = '[FAIL]'; $color = 'Red' }
    }
    $vmpTag = if ($c.vmp_relevant) { 'VMP' } else { '-' }
    Write-Host ("{0,-10}{1,-14}" -f $c.id, $c.category) -NoNewline
    Write-Host ("{0,-11}" -f $badge) -ForegroundColor $color -NoNewline
    Write-Host ("{0,-6}{1}" -f $vmpTag, $c.name)

    if ($VerboseReport -or $c.severity -ne 'PASS') {
        Write-Host ("          Detail: {0}" -f $c.detail) -ForegroundColor DarkGray
    } else {
        $sd = [string]$c.detail
        if ($sd.Length -gt 110) { $sd = $sd.Substring(0, 107) + '...' }
        Write-Host ("          {0}" -f $sd) -ForegroundColor DarkGray
    }
    if ($c.remediation -and ($VerboseReport -or $c.severity -eq 'HARD_VM_DETECT' -or $c.severity -eq 'SOFT_WARNING')) {
        Write-Host ("          Remediation: {0}" -f $c.remediation) -ForegroundColor Yellow
    }
}

Write-Host ""
Write-Host ('=' * 88)
$scColor  = if ($score -ge 90) { 'Green' } elseif ($score -ge 70) { 'Yellow' } else { 'Red' }
$vmpColor = if ($vmpPass) { 'Green' } else { 'Red' }
$genColor = if ($genPass) { 'Green' } else { 'Red' }
Write-Host ("  UNIFIED STEALTH SCORE : {0} / 100%" -f $score) -ForegroundColor $scColor
Write-Host ("  VMP 3.x-3.10 VERDICT  : {0} ({1} hard detects, {2} warnings / {3} VMP checks)" -f $UnifiedReport.summary.vmp_verdict, $vmpHard, $vmpWarn, $vmpTotal) -ForegroundColor $vmpColor
Write-Host ("  GENERAL ANTI-VM       : {0} ({1} hard detects, {2} warnings, {3} info, {4} pass)" -f $UnifiedReport.summary.general_verdict, $hardTotal, $warnTotal, $infoTotal, $passTotal) -ForegroundColor $genColor
Write-Host ("  OVERALL VERDICT       : {0}" -f $unifiedVerdict) -ForegroundColor $genColor
Write-Host ('=' * 88)

exit $(if ($hardTotal -eq 0) { 0 } else { 2 })
