#Requires -Version 5.1
<#
.SYNOPSIS
    Audits and safely configures guest clock/timer hygiene (bcdedit), High Performance power plan,
    display/EDID health, WMI hardware classes, and TPM 2.0 / Secure Boot posture.

.DESCRIPTION
    CRITICAL TECHNICAL ACCURACY NOTE ON useplatformclock / HPET:
      Do NOT force `bcdedit /set useplatformclock true`!
      Enabling `useplatformclock true` forces Windows QueryPerformanceCounter (QPC) to read
      the legacy HPET (MMIO timer) instead of hardware invariant TSC (`invtsc`). Inside a VM,
      HPET reads trap to the hypervisor on every QPC call, dramatically increasing timing
      overhead, degrading stealth, and exposing a non-TSC QPC frequency (14.318 MHz / 24 MHz)
      flagged by modern anti-VM detectors.
      The correct stealth configuration is `useplatformclock` ABSENT (deleted) or `No` so
      Windows uses hardware invariant TSC, paired with `tscsyncpolicy Enhanced` and optionally
      `disabledynamictick yes`.
#>

Set-StrictMode -Version Latest

$script:VmWmiPattern = '(?i)\b(QEMU|BOCHS|BXPC|VBOX|VIRTUALBOX|VMWARE|VIRTIO|RED\s*HAT|INNOTEK|PARALLELS|XENVMM|SEABIOS|OVMF|EDK\s*II|TIANOCORE|VRTUAL|VIRTUAL\s+MACHINE|MSFT\s+VIRTUAL|HYPER-V|STANDARD\s+PC)\b'
$script:BannedDisplayVidPattern = '(?i)(VEN_1234|VEN_15AD|VEN_80EE|VEN_1AF4|VEN_1B36|VEN_1414)'

function New-TimingFinding {
    param(
        [Parameter(Mandatory = $true)][string]$Check,
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][ValidateSet('PASS', 'WARN', 'FAIL', 'INFO', 'FIXED', 'SKIPPED')][string]$Status,
        [string]$Target = '',
        [string]$CurrentValue = '',
        [string]$Detail = '',
        [string]$Recommendation = ''
    )

    return [PSCustomObject]@{
        Module           = 'TimingAndSystem'
        Check            = $Check
        Category         = $Category
        Status           = $Status
        Volatile         = $false
        PersistenceLayer = 'System Configuration / Firmware / WMI'
        Target           = $Target
        CurrentValue     = $CurrentValue
        Detail           = $Detail
        Recommendation   = $Recommendation
    }
}

function Get-BcdCurrentEntries {
    $result = [PSCustomObject]@{
        Success = $false
        RawText = ''
        Error   = ''
        Entries = @{}
    }

    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            $result.Error = 'Administrator privileges required to read the Windows BCD store.'
            return $result
        }
    }
    catch { }

    try {
        $rawLines = & bcdedit.exe /enum '{current}' 2>&1
        $exitCode = $LASTEXITCODE
        $joined = ($rawLines | ForEach-Object { [string]$_ }) -join "`r`n"
        $result.RawText = $joined

        if ($exitCode -ne 0) {
            $result.Error = $joined.Trim()
            return $result
        }

        $entries = @{}
        foreach ($line in $rawLines) {
            $s = [string]$line
            if ($s -match '^\s*([A-Za-z0-9_]+)\s{2,}(.+?)\s*$') {
                $key = $Matches[1].ToLowerInvariant()
                $val = $Matches[2].Trim()
                $entries[$key] = $val
            }
        }
        $result.Entries = $entries
        $result.Success = $true
        return $result
    }
    catch {
        $result.Error = $_.Exception.Message
        return $result
    }
}

function Get-ActivePowerSchemeInfo {
    $info = [PSCustomObject]@{
        Success = $false
        Guid    = ''
        Name    = ''
        Raw     = ''
    }

    try {
        $out = (& powercfg.exe /getactivescheme 2>&1) -join ' '
        $info.Raw = $out.Trim()
        if ($LASTEXITCODE -eq 0 -and $out -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s*\((.+?)\)') {
            $info.Guid = $Matches[1].ToLowerInvariant()
            $info.Name = $Matches[2].Trim()
            $info.Success = $true
        }
    }
    catch { }

    return $info
}

function Convert-EdidUint16ArrayToString {
    param([object]$Array)
    if ($null -eq $Array) { return '' }
    $chars = New-Object System.Collections.ArrayList
    foreach ($code in $Array) {
        $n = [int]$code
        if ($n -eq 0) { break }
        if ($n -ge 32 -and $n -le 126) {
            [void]$chars.Add([char]$n)
        }
    }
    return (-join $chars)
}

function Invoke-TimingAndSystemAudit {
    <#
    .SYNOPSIS
        Audits and optionally optimizes guest timing/BCD settings, power scheme, display/EDID,
        WMI hardware telemetry, and TPM 2.0 / Secure Boot status.
    #>
    [CmdletBinding()]
    param(
        [switch]$Apply,
        [string]$BackupDir = ''
    )

    $findings = New-Object System.Collections.ArrayList
    $bcdBackupObj = $null
    $powerBackupObj = $null

    # -------------------------------------------------------------------------
    # 1. BCD Clock / Timer Hygiene (useplatformclock, useplatformtick, disabledynamictick, tscsyncpolicy)
    # -------------------------------------------------------------------------
    $bcd = Get-BcdCurrentEntries
    if (-not $bcd.Success) {
        [void]$findings.Add((New-TimingFinding `
            -Check 'BCD Timer & Clock Configuration (bcdedit)' `
            -Category 'Timing-BCD' `
            -Status 'INFO' `
            -Target 'BCD {current}' `
            -CurrentValue 'Requires Administrator' `
            -Detail ("Could not enumerate BCD {{current}} (normal when running non-elevated): {0}" -f $bcd.Error) `
            -Recommendation 'Run elevated as Administrator to inspect/configure bcdedit timer settings. Note: NEVER force useplatformclock true (HPET hurts timing stealth!).'))
    }
    else {
        $timerKeys = @('useplatformclock', 'useplatformtick', 'disabledynamictick', 'tscsyncpolicy', 'hypervisorlaunchtype')
        $currentBcdState = @{}
        foreach ($k in $timerKeys) {
            if ($bcd.Entries.ContainsKey($k)) {
                $currentBcdState[$k] = $bcd.Entries[$k]
            }
            else {
                $currentBcdState[$k] = $null
            }
        }

        if ($Apply -and -not [string]::IsNullOrWhiteSpace($BackupDir)) {
            $bcd.RawText | Set-Content -LiteralPath (Join-Path $BackupDir 'bcd-backup.txt') -Encoding UTF8
            $bcdBackupObj = [PSCustomObject]@{
                useplatformclock     = $currentBcdState['useplatformclock']
                useplatformtick      = $currentBcdState['useplatformtick']
                disabledynamictick   = $currentBcdState['disabledynamictick']
                tscsyncpolicy        = $currentBcdState['tscsyncpolicy']
                hypervisorlaunchtype = $currentBcdState['hypervisorlaunchtype']
            }
            $bcdBackupObj | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $BackupDir 'bcd-state.json') -Encoding UTF8
        }

        # 1a. useplatformclock — MUST NOT be forced to true/yes (HPET increases VM-exit overhead!)
        $upc = $currentBcdState['useplatformclock']
        if ($null -ne $upc -and $upc -match '^(?i)(yes|true|1)$') {
            if ($Apply) {
                & bcdedit.exe /deletevalue useplatformclock 2>$null | Out-Null
                $ok = ($LASTEXITCODE -eq 0)
                [void]$findings.Add((New-TimingFinding `
                    -Check 'BCD useplatformclock (HPET vs Invariant TSC)' `
                    -Category 'Timing-BCD' `
                    -Status $(if ($ok) { 'FIXED' } else { 'FAIL' }) `
                    -Target 'bcdedit /enum {current}' `
                    -CurrentValue $(if ($ok) { 'Deleted (reverted to native invariant TSC)' } else { $upc }) `
                    -Detail 'Removed useplatformclock=Yes. Forcing HPET via useplatformclock true causes MMIO VM-exits on every QPC call, degrades performance, and hurts timing stealth.' `
                    -Recommendation 'Reboot guest so Windows QPC uses hardware invariant TSC (invtsc).'))
            }
            else {
                [void]$findings.Add((New-TimingFinding `
                    -Check 'BCD useplatformclock (HPET vs Invariant TSC)' `
                    -Category 'Timing-BCD' `
                    -Status 'FAIL' `
                    -Target 'bcdedit /enum {current}' `
                    -CurrentValue ("useplatformclock = {0}" -f $upc) `
                    -Detail 'useplatformclock is enabled! Forcing HPET increases VM-exit overhead on every QPC call and exposes a 14.318/24 MHz HPET QPC frequency instead of invariant TSC.' `
                    -Recommendation 'Run with -Apply (or `bcdedit /deletevalue useplatformclock`) so Windows uses native invariant TSC. NEVER set useplatformclock true for VM stealth!'))
            }
        }
        else {
            $upcLabel = if ($null -eq $upc) { 'Absent (default: native invariant TSC)' } else { $upc }
            [void]$findings.Add((New-TimingFinding `
                -Check 'BCD useplatformclock (HPET vs Invariant TSC)' `
                -Category 'Timing-BCD' `
                -Status 'PASS' `
                -Target 'bcdedit /enum {current}' `
                -CurrentValue $upcLabel `
                -Detail 'HPET is NOT forced. Windows uses hardware invariant TSC for QPC (optimal for low-overhead timing stealth; never set useplatformclock true).'))
        }

        # 1b. useplatformtick, disabledynamictick, tscsyncpolicy
        $upt = if ($null -eq $currentBcdState['useplatformtick']) { 'Absent' } else { $currentBcdState['useplatformtick'] }
        $ddt = if ($null -eq $currentBcdState['disabledynamictick']) { 'Absent' } else { $currentBcdState['disabledynamictick'] }
        $tsp = if ($null -eq $currentBcdState['tscsyncpolicy']) { 'Absent (Default)' } else { $currentBcdState['tscsyncpolicy'] }

        if ($Apply) {
            $appliedChanges = New-Object System.Collections.ArrayList
            if ($ddt -notmatch '^(?i)(yes|true)$') {
                & bcdedit.exe /set disabledynamictick yes 2>$null | Out-Null
                if ($LASTEXITCODE -eq 0) { [void]$appliedChanges.Add('disabledynamictick=yes') }
            }
            if ($tsp -notmatch '^(?i)enhanced$') {
                & bcdedit.exe /set tscsyncpolicy Enhanced 2>$null | Out-Null
                if ($LASTEXITCODE -eq 0) { [void]$appliedChanges.Add('tscsyncpolicy=Enhanced') }
            }
            # Leave useplatformtick absent/false unless explicitly problematic (forcing platform tick also adds timer overhead)
            if ($upt -match '^(?i)(yes|true)$') {
                & bcdedit.exe /deletevalue useplatformtick 2>$null | Out-Null
                if ($LASTEXITCODE -eq 0) { [void]$appliedChanges.Add('deleted useplatformtick') }
            }

            $timerStatus = if ($appliedChanges.Count -gt 0) { 'FIXED' } else { 'PASS' }
            [void]$findings.Add((New-TimingFinding `
                -Check 'BCD Timer Hygiene (useplatformtick / disabledynamictick / tscsyncpolicy)' `
                -Category 'Timing-BCD' `
                -Status $timerStatus `
                -Target 'bcdedit /enum {current}' `
                -CurrentValue ("useplatformtick={0}; disabledynamictick={1}; tscsyncpolicy={2}" -f $upt, $ddt, $tsp) `
                -Detail $(if ($appliedChanges.Count -gt 0) { "Applied BCD timer tuning: " + ($appliedChanges -join ', ') + " (reboot required to take effect)." } else { "BCD timer settings already optimal." }) `
                -Recommendation 'Keep useplatformclock and useplatformtick disabled/absent to avoid HPET/synthetic tick overhead.'))
        }
        else {
            $warnTimer = ($upt -match '^(?i)(yes|true)$')
            [void]$findings.Add((New-TimingFinding `
                -Check 'BCD Timer Hygiene (useplatformtick / disabledynamictick / tscsyncpolicy)' `
                -Category 'Timing-BCD' `
                -Status $(if ($warnTimer) { 'WARN' } else { 'PASS' }) `
                -Target 'bcdedit /enum {current}' `
                -CurrentValue ("useplatformtick={0}; disabledynamictick={1}; tscsyncpolicy={2}" -f $upt, $ddt, $tsp) `
                -Detail $(if ($warnTimer) { 'useplatformtick=Yes increases synthetic timer interrupt overhead; prefer default/absent.' } else { 'No synthetic platform-tick override forced. With -Apply, disabledynamictick=yes and tscsyncpolicy=Enhanced are applied safely.' }) `
                -Recommendation 'Do not force useplatformclock or useplatformtick; optionally apply disabledynamictick=yes and tscsyncpolicy=Enhanced with -Apply.'))
        }

        # 1c. Guest hypervisorlaunchtype check (nested VBS/Hyper-V inside guest destroys stealth!)
        $hlt = $currentBcdState['hypervisorlaunchtype']
        if ($null -ne $hlt -and $hlt -match '^(?i)auto$') {
            [void]$findings.Add((New-TimingFinding `
                -Check 'BCD hypervisorlaunchtype (Guest Nested Hyper-V / VBS)' `
                -Category 'Timing-BCD' `
                -Status 'WARN' `
                -Target 'bcdedit /enum {current}' `
                -CurrentValue ("hypervisorlaunchtype = {0}" -f $hlt) `
                -Detail 'hypervisorlaunchtype is Auto. Inside a stealth guest VM, active VBS/Hyper-V forces CPUID.01h:ECX[31]=1 and ruins RDTSC timing (on a bare-metal host, this indicates VBS/HVCI is enabled).' `
                -Recommendation 'Inside a guest VM, disable VBS/Memory Integrity and run `bcdedit /set hypervisorlaunchtype off` (do NOT blindly change on a host unless intending to disable VBS).'))
        }
        else {
            [void]$findings.Add((New-TimingFinding `
                -Check 'BCD hypervisorlaunchtype (Guest Nested Hyper-V / VBS)' `
                -Category 'Timing-BCD' `
                -Status 'PASS' `
                -Target 'bcdedit /enum {current}' `
                -CurrentValue $(if ($null -eq $hlt) { 'Absent / Off' } else { $hlt }) `
                -Detail 'Guest nested Hyper-V launcher is not forced to Auto.'))
        }
    }

    # -------------------------------------------------------------------------
    # 2. High Performance Power Plan
    # -------------------------------------------------------------------------
    $highPerfGuid = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
    $powerInfo = Get-ActivePowerSchemeInfo
    if ($powerInfo.Success) {
        $isHighPerf = ($powerInfo.Guid -eq $highPerfGuid) -or ($powerInfo.Name -match '(?i)High\s*performance|Ultimate\s*(Performance|Power)')
        if ($isHighPerf) {
            [void]$findings.Add((New-TimingFinding `
                -Check 'Windows Power Plan (CPU Frequency & Timer Stability)' `
                -Category 'Power' `
                -Status 'PASS' `
                -Target 'powercfg' `
                -CurrentValue ("{0} ({1})" -f $powerInfo.Name, $powerInfo.Guid) `
                -Detail 'High/Ultimate Performance power plan is already active, minimizing P-state frequency jitter.'))
        }
        elseif ($Apply) {
            $powerBackupObj = [PSCustomObject]@{
                OriginalGuid = $powerInfo.Guid
                OriginalName = $powerInfo.Name
            }
            if (-not [string]::IsNullOrWhiteSpace($BackupDir)) {
                $powerBackupObj | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $BackupDir 'power-backup.json') -Encoding UTF8
            }

            # Attempt to activate High Performance; if hidden (Modern Standby / S0ix), duplicate first
            & powercfg.exe /setactive $highPerfGuid 2>$null | Out-Null
            if ($LASTEXITCODE -ne 0) {
                $dupOut = (& powercfg.exe /duplicatescheme $highPerfGuid 2>&1) -join ' '
                if ($dupOut -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
                    $newGuid = $Matches[1]
                    & powercfg.exe /setactive $newGuid 2>$null | Out-Null
                }
            }
            $verifyPower = Get-ActivePowerSchemeInfo
            $switched = ($verifyPower.Success -and ($verifyPower.Guid -ne $powerInfo.Guid))
            [void]$findings.Add((New-TimingFinding `
                -Check 'Windows Power Plan (CPU Frequency & Timer Stability)' `
                -Category 'Power' `
                -Status $(if ($switched) { 'FIXED' } else { 'WARN' }) `
                -Target 'powercfg' `
                -CurrentValue ("{0} ({1})" -f $verifyPower.Name, $verifyPower.Guid) `
                -Detail $(if ($switched) { "Switched power plan from '{0}' to '{1}'." -f $powerInfo.Name, $verifyPower.Name } else { "System may use S0 Modern Standby which restricts custom power plans; original '{0}' retained." -f $powerInfo.Name }) `
                -Recommendation 'Keep High Performance active inside the guest VM to eliminate CPU frequency throttling jitter.'))
        }
        else {
            [void]$findings.Add((New-TimingFinding `
                -Check 'Windows Power Plan (CPU Frequency & Timer Stability)' `
                -Category 'Power' `
                -Status 'WARN' `
                -Target 'powercfg' `
                -CurrentValue ("{0} ({1})" -f $powerInfo.Name, $powerInfo.Guid) `
                -Detail 'Non-High-Performance power plan active; CPU throttling/idle states can add timing jitter.' `
                -Recommendation 'Run with -Apply to switch to High Performance power plan (backed up for rollback).'))
        }
    }

    # -------------------------------------------------------------------------
    # 3. Display Resolution, Refresh Rate & Monitor EDID
    # -------------------------------------------------------------------------
    $videoControllers = @()
    try {
        $videoControllers = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop)
    }
    catch { }

    $gpuSummaries = New-Object System.Collections.ArrayList
    $gpuIssues = New-Object System.Collections.ArrayList
    $maxW = 0
    $maxH = 0
    $maxHz = 0

    foreach ($vc in $videoControllers) {
        $vName = [string]$vc.Name
        $vCompat = [string]$vc.AdapterCompatibility
        $vPnp = [string]$vc.PNPDeviceID
        $w = if ($null -ne $vc.CurrentHorizontalResolution) { [int]$vc.CurrentHorizontalResolution } else { 0 }
        $h = if ($null -ne $vc.CurrentVerticalResolution)   { [int]$vc.CurrentVerticalResolution }   else { 0 }
        $hz = if ($null -ne $vc.CurrentRefreshRate)         { [int]$vc.CurrentRefreshRate }          else { 0 }
        if ($w -gt $maxW) { $maxW = $w }
        if ($h -gt $maxH) { $maxH = $h }
        if ($hz -gt $maxHz) { $maxHz = $hz }

        [void]$gpuSummaries.Add(("{0} [{1}x{2}@{3}Hz]" -f $vName, $w, $h, $hz))

        if (($vPnp -match $script:BannedDisplayVidPattern) -or ($vName -match $script:VmWmiPattern) -or ($vCompat -match $script:VmWmiPattern)) {
            [void]$gpuIssues.Add(("Virtual GPU detected: {0} ({1})" -f $vName, $vPnp))
        }
        elseif ($vName -match '(?i)Microsoft Basic Display') {
            [void]$gpuIssues.Add('Microsoft Basic Display Adapter active (missing real GPU driver / passthrough)')
        }
    }

    # Check Monitor EDID via WmiMonitorID (root\wmi)
    $edidMonitors = New-Object System.Collections.ArrayList
    $edidError = ''
    try {
        $monList = @(Get-CimInstance -Namespace 'root\wmi' -ClassName 'WmiMonitorID' -ErrorAction Stop)
        foreach ($m in $monList) {
            $mfg = Convert-EdidUint16ArrayToString -Array $m.ManufacturerName
            $prod = Convert-EdidUint16ArrayToString -Array $m.UserFriendlyName
            if ([string]::IsNullOrWhiteSpace($prod)) { $prod = $m.InstanceName }
            [void]$edidMonitors.Add(("{0}:{1}" -f $mfg, $prod))
        }
    }
    catch {
        $edidError = $_.Exception.Message
    }

    if ($gpuIssues.Count -gt 0) {
        [void]$findings.Add((New-TimingFinding `
            -Check 'Display Adapter & Resolution / Refresh Rate' `
            -Category 'Display-EDID' `
            -Status 'FAIL' `
            -Target 'Win32_VideoController' `
            -CurrentValue ($gpuSummaries -join '; ') `
            -Detail ($gpuIssues -join '; ') `
            -Recommendation 'Use VFIO physical GPU passthrough with an external monitor (or dummy EDID plug) for zero virtual display artifacts.'))
    }
    elseif ($maxW -lt 1920 -or $maxH -lt 1080) {
        [void]$findings.Add((New-TimingFinding `
            -Check 'Display Adapter & Resolution / Refresh Rate' `
            -Category 'Display-EDID' `
            -Status 'WARN' `
            -Target 'Win32_VideoController' `
            -CurrentValue ($gpuSummaries -join '; ') `
            -Detail ("Active resolution ({0}x{1}@{2}Hz) is below standard 1920x1080 workstation baseline." -f $maxW, $maxH, $maxHz) `
            -Recommendation 'Configure display to at least 1920x1080 @ 60Hz+.'))
    }
    else {
        [void]$findings.Add((New-TimingFinding `
            -Check 'Display Adapter & Resolution / Refresh Rate' `
            -Category 'Display-EDID' `
            -Status 'PASS' `
            -Target 'Win32_VideoController' `
            -CurrentValue ($gpuSummaries -join '; ') `
            -Detail ("Authentic GPU(s) and workstation resolution ({0}x{1}@{2}Hz) detected." -f $maxW, $maxH, $maxHz)))
    }

    if ($edidMonitors.Count -gt 0) {
        [void]$findings.Add((New-TimingFinding `
            -Check 'Monitor EDID Presence (WmiMonitorID)' `
            -Category 'Display-EDID' `
            -Status 'PASS' `
            -Target 'root\wmi:WmiMonitorID' `
            -CurrentValue ($edidMonitors -join '; ') `
            -Detail ("Valid hardware monitor EDID descriptor(s) present ({0} display(s))." -f $edidMonitors.Count)))
    }
    elseif (-not [string]::IsNullOrWhiteSpace($edidError)) {
        [void]$findings.Add((New-TimingFinding `
            -Check 'Monitor EDID Presence (WmiMonitorID)' `
            -Category 'Display-EDID' `
            -Status 'WARN' `
            -Target 'root\wmi:WmiMonitorID' `
            -CurrentValue 'Query failed / absent' `
            -Detail ("No EDID monitor descriptor returned ({0}). Virtual GPUs without EDID often fail WmiMonitorID." -f $edidError) `
            -Recommendation 'Pass through physical GPU attached to a real monitor or HDMI/DP EDID emulator plug.'))
    }
    else {
        [void]$findings.Add((New-TimingFinding `
            -Check 'Monitor EDID Presence (WmiMonitorID)' `
            -Category 'Display-EDID' `
            -Status 'WARN' `
            -Target 'root\wmi:WmiMonitorID' `
            -CurrentValue '0 EDID entries' `
            -Detail 'No monitor EDID descriptors found; anti-VM tools check WmiMonitorID to spot headless/emulated displays.' `
            -Recommendation 'Attach physical display or EDID emulator to VFIO GPU.'))
    }

    # -------------------------------------------------------------------------
    # 4. Core WMI Hardware Audit (ComputerSystem, BIOS, BaseBoard, DiskDrive, ThermalZone)
    # -------------------------------------------------------------------------
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $csText = "{0} / {1}" -f $cs.Manufacturer, $cs.Model
        $csDirty = ($csText -match $script:VmWmiPattern)
        $hvPresent = [bool]$cs.HypervisorPresent

        $csStatus = if ($csDirty) { 'FAIL' } elseif ($hvPresent) { 'WARN' } else { 'PASS' }
        $csDetail = "Manufacturer='{0}', Model='{1}', HypervisorPresent={2}." -f $cs.Manufacturer, $cs.Model, $hvPresent
        if ($hvPresent -and -not $csDirty) {
            $csDetail += ' NOTE: HypervisorPresent=True indicates either an active guest hypervisor OR bare-metal Windows VBS/Hyper-V root partition.'
        }
        [void]$findings.Add((New-TimingFinding `
            -Check 'WMI Win32_ComputerSystem' `
            -Category 'WMI-Hardware' `
            -Status $csStatus `
            -Target 'ROOT\CIMV2:Win32_ComputerSystem' `
            -CurrentValue ("{0} | HypervisorPresent={1}" -f $csText, $hvPresent) `
            -Detail $csDetail `
            -Recommendation $(if ($csDirty -or $hvPresent) { 'Spoof SMBIOS Type 1 and clear CPUID.01h:ECX[31] (disable hypervisor bit / VBS) at hypervisor layer.' } else { '' })))
    }
    catch {
        [void]$findings.Add((New-TimingFinding -Check 'WMI Win32_ComputerSystem' -Category 'WMI-Hardware' -Status 'INFO' -Target 'Win32_ComputerSystem' -Detail $_.Exception.Message))
    }

    try {
        $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
        $biosText = "{0} | {1} | SN={2}" -f $bios.Manufacturer, $bios.SMBIOSBIOSVersion, $bios.SerialNumber
        $biosDirty = ($biosText -match $script:VmWmiPattern)
        [void]$findings.Add((New-TimingFinding `
            -Check 'WMI Win32_BIOS' `
            -Category 'WMI-Hardware' `
            -Status $(if ($biosDirty) { 'FAIL' } else { 'PASS' }) `
            -Target 'ROOT\CIMV2:Win32_BIOS' `
            -CurrentValue $biosText `
            -Detail $(if ($biosDirty) { 'VM vendor signature found in Win32_BIOS.' } else { 'Win32_BIOS reports non-VM OEM firmware identity.' }) `
            -Recommendation $(if ($biosDirty) { 'Patch SMBIOS Type 0 and OVMF PcdFirmwareVendor at hypervisor/firmware layer.' } else { '' })))
    }
    catch { }

    try {
        $bb = Get-CimInstance -ClassName Win32_BaseBoard -ErrorAction Stop
        $bbText = "{0} | {1} | SN={2}" -f $bb.Manufacturer, $bb.Product, $bb.SerialNumber
        $bbDirty = ($bbText -match $script:VmWmiPattern)
        [void]$findings.Add((New-TimingFinding `
            -Check 'WMI Win32_BaseBoard' `
            -Category 'WMI-Hardware' `
            -Status $(if ($bbDirty) { 'FAIL' } else { 'PASS' }) `
            -Target 'ROOT\CIMV2:Win32_BaseBoard' `
            -CurrentValue $bbText `
            -Detail $(if ($bbDirty) { 'VM vendor signature found in Win32_BaseBoard.' } else { 'Win32_BaseBoard reports authentic motherboard metadata.' }) `
            -Recommendation $(if ($bbDirty) { 'Populate SMBIOS Type 2 (<baseBoard>) in libvirt/VBox/VMware config.' } else { '' })))
    }
    catch { }

    try {
        $disks = @(Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction Stop)
        $diskNames = New-Object System.Collections.ArrayList
        $dirtyDisks = New-Object System.Collections.ArrayList
        foreach ($d in $disks) {
            $dDesc = "{0} ({1}, {2} GB)" -f $d.Model, $d.InterfaceType, [math]::Round(($d.Size / 1GB), 1)
            [void]$diskNames.Add($dDesc)
            if (($d.Model -match $script:VmWmiPattern) -or ($d.PNPDeviceID -match $script:VmWmiPattern)) {
                [void]$dirtyDisks.Add($dDesc)
            }
        }
        [void]$findings.Add((New-TimingFinding `
            -Check 'WMI Win32_DiskDrive' `
            -Category 'WMI-Hardware' `
            -Status $(if ($dirtyDisks.Count -gt 0) { 'FAIL' } else { 'PASS' }) `
            -Target 'ROOT\CIMV2:Win32_DiskDrive' `
            -CurrentValue ($diskNames -join '; ') `
            -Detail $(if ($dirtyDisks.Count -gt 0) { 'Virtual disk model/PNP ID detected: ' + ($dirtyDisks -join '; ') } else { 'All reported storage drives have realistic non-VM identities.' }) `
            -Recommendation $(if ($dirtyDisks.Count -gt 0) { 'Use VFIO NVMe passthrough or spoof SATA/NVMe model & serial at hypervisor layer.' } else { '' })))
    }
    catch { }

    # MSAcpi_ThermalZoneTemperature (ROOT\WMI) — often requires admin and absent on many VMs
    try {
        $tz = @(Get-CimInstance -Namespace 'root\wmi' -ClassName 'MSAcpi_ThermalZoneTemperature' -ErrorAction Stop)
        if ($tz.Count -gt 0) {
            $tempsC = @($tz | ForEach-Object { [math]::Round((($_.CurrentTemperature / 10.0) - 273.15), 1) })
            [void]$findings.Add((New-TimingFinding `
                -Check 'WMI ACPI Thermal Zone Sensors (MSAcpi_ThermalZoneTemperature)' `
                -Category 'WMI-Hardware' `
                -Status 'PASS' `
                -Target 'root\wmi:MSAcpi_ThermalZoneTemperature' `
                -CurrentValue (($tempsC | ForEach-Object { "{0} C" -f $_ }) -join ', ') `
                -Detail ("Found {0} ACPI thermal zone sensor(s) returning live temperature readings." -f $tz.Count)))
        }
        else {
            [void]$findings.Add((New-TimingFinding `
                -Check 'WMI ACPI Thermal Zone Sensors (MSAcpi_ThermalZoneTemperature)' `
                -Category 'WMI-Hardware' `
                -Status 'WARN' `
                -Target 'root\wmi:MSAcpi_ThermalZoneTemperature' `
                -CurrentValue '0 sensors' `
                -Detail 'No ACPI thermal zones returned. Some anti-VM suites (Al-Khaser/VMAware) treat missing thermal zones as a weak VM heuristic (note: some physical desktops also lack ACPI thermal zones).' `
                -Recommendation 'Optionally inject an ACPI thermal zone SSDT on KVM/QEMU if targeting thermal-sensor heuristics.'))
        }
    }
    catch {
        $errMsg = $_.Exception.Message
        $isAccessDenied = ($errMsg -match '(?i)access\s*denied|0x80041003')
        [void]$findings.Add((New-TimingFinding `
            -Check 'WMI ACPI Thermal Zone Sensors (MSAcpi_ThermalZoneTemperature)' `
            -Category 'WMI-Hardware' `
            -Status $(if ($isAccessDenied) { 'INFO' } else { 'WARN' }) `
            -Target 'root\wmi:MSAcpi_ThermalZoneTemperature' `
            -CurrentValue $(if ($isAccessDenied) { 'Requires Administrator' } else { 'Not supported / Absent' }) `
            -Detail $(if ($isAccessDenied) { 'Querying MSAcpi_ThermalZoneTemperature requires Administrator privileges.' } else { "MSAcpi_ThermalZoneTemperature unavailable ($errMsg). Common on VMs and some desktop motherboards." }) `
            -Recommendation $(if ($isAccessDenied) { 'Re-run elevated as Administrator to verify thermal sensors.' } else { 'Optional: inject ACPI thermal zone SSDT if targeting thermal-zone heuristics.' })))
    }

    # -------------------------------------------------------------------------
    # 5. TPM 2.0 & Secure Boot Status
    # -------------------------------------------------------------------------
    $sbStatus = 'INFO'
    $sbVal = 'Unknown'
    $sbDetail = ''
    try {
        $sbEnabled = Confirm-SecureBootUEFI -ErrorAction Stop
        if ($sbEnabled) {
            $sbStatus = 'PASS'
            $sbVal = 'Enabled (UEFI Secure Boot On)'
            $sbDetail = 'UEFI Secure Boot is enabled.'
        }
        else {
            $sbStatus = 'WARN'
            $sbVal = 'Disabled (UEFI)'
            $sbDetail = 'UEFI Secure Boot is currently disabled; modern Windows 11 physical workstations typically have Secure Boot enabled.'
        }
    }
    catch {
        # Fallback to read-only registry state when non-elevated
        $sbRegPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State'
        if (Test-Path -LiteralPath $sbRegPath) {
            $sbProps = Get-ItemProperty -LiteralPath $sbRegPath -ErrorAction SilentlyContinue
            if ($null -ne $sbProps -and ($sbProps.PSObject.Properties.Name -contains 'UEFISecureBootEnabled')) {
                if ([int]$sbProps.UEFISecureBootEnabled -eq 1) {
                    $sbStatus = 'PASS'
                    $sbVal = 'Enabled (Registry UEFISecureBootEnabled=1)'
                    $sbDetail = 'UEFI Secure Boot is enabled (verified via SecureBoot\State registry).'
                }
                else {
                    $sbStatus = 'WARN'
                    $sbVal = 'Disabled (Registry UEFISecureBootEnabled=0)'
                    $sbDetail = 'UEFI Secure Boot is disabled.'
                }
            }
        }
        else {
            $sbStatus = 'WARN'
            $sbVal = 'Legacy BIOS / Unavailable'
            $sbDetail = ("Confirm-SecureBootUEFI unavailable ({0}); system may be Legacy BIOS (CSM) or non-elevated." -f $_.Exception.Message)
        }
    }
    [void]$findings.Add((New-TimingFinding `
        -Check 'UEFI Secure Boot Status' `
        -Category 'Firmware-Security' `
        -Status $sbStatus `
        -Target 'UEFI Secure Boot' `
        -CurrentValue $sbVal `
        -Detail $sbDetail `
        -Recommendation $(if ($sbStatus -ne 'PASS') { 'Use pure UEFI (OVMF without CSM) with Microsoft/OEM Secure Boot keys enrolled (eliminates FIRM 0xC0000/0xE0000 leaks too).' } else { '' })))

    # TPM 2.0 check via Win32_Tpm (gracefully handles non-admin)
    try {
        $tpm = Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftTpm' -ClassName 'Win32_Tpm' -ErrorAction Stop
        if ($null -ne $tpm) {
            $spec = [string]$tpm.SpecVersion
            $mfgTxt = [string]$tpm.ManufacturerIdTxt
            $is20 = ($spec -match '^2\.0')
            $isSwtpmDefault = ($mfgTxt -match '(?i)^(IBM|SW\s*TPM|QEMU)')
            $tpmStatus = if (-not $is20 -or $isSwtpmDefault) { 'WARN' } else { 'PASS' }
            $tpmDetail = "TPM Present: SpecVersion='{0}', Manufacturer='{1}', Activated={2}, Enabled={3}." -f $spec, $mfgTxt, $tpm.IsActivated_InitialValue, $tpm.IsEnabled_InitialValue
            if ($isSwtpmDefault) {
                $tpmDetail += ' WARNING: Default libtpms/swtpm manufacturer ("IBM"/"SW TPM") detected!'
            }
            [void]$findings.Add((New-TimingFinding `
                -Check 'TPM 2.0 Presence & Manufacturer' `
                -Category 'Firmware-Security' `
                -Status $tpmStatus `
                -Target 'root\CIMV2\Security\MicrosoftTpm:Win32_Tpm' `
                -CurrentValue ("v{0} ({1})" -f $spec, $mfgTxt) `
                -Detail $tpmDetail `
                -Recommendation $(if ($isSwtpmDefault) { 'Patch libtpms VendorString.h to realistic hardware TPM vendor (e.g., IFX/NTC/INTC/AMD) and customize swtpm-localca.' } elseif (-not $is20) { 'Attach a vTPM 2.0 (CRB) device in hypervisor config.' } else { '' })))
        }
        else {
            [void]$findings.Add((New-TimingFinding `
                -Check 'TPM 2.0 Presence & Manufacturer' `
                -Category 'Firmware-Security' `
                -Status 'WARN' `
                -Target 'Win32_Tpm' `
                -CurrentValue 'Not Present' `
                -Detail 'No TPM 2.0 device found.' `
                -Recommendation 'Enable TPM 2.0 CRB (swtpm with patched libtpms on KVM, or --tpm-type=2.0 on VirtualBox 7.x).'))
        }
    }
    catch {
        $err = $_.Exception.Message
        $isDenied = ($err -match '(?i)access\s*denied|0x80041003')
        [void]$findings.Add((New-TimingFinding `
            -Check 'TPM 2.0 Presence & Manufacturer' `
            -Category 'Firmware-Security' `
            -Status $(if ($isDenied) { 'INFO' } else { 'WARN' }) `
            -Target 'Win32_Tpm' `
            -CurrentValue $(if ($isDenied) { 'Requires Administrator' } else { 'Unavailable' }) `
            -Detail $(if ($isDenied) { 'Querying Win32_Tpm requires Administrator privileges.' } else { "TPM query failed: $err" }) `
            -Recommendation 'Run elevated as Administrator to verify TPM 2.0 presence and manufacturer string.'))
    }

    return [PSCustomObject]@{
        Findings    = $findings.ToArray()
        BcdBackup   = $bcdBackupObj
        PowerBackup = $powerBackupObj
    }
}

Export-ModuleMember -Function @(
    'Invoke-TimingAndSystemAudit'
)
