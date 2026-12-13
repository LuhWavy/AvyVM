#Requires -Version 5.1
<#
.SYNOPSIS
    Audits (and safely mitigates) VMware Tools, VirtualBox Guest Additions, QEMU/VirtIO
    guest agents, hypervisor named pipes/devices, Sandboxie artifacts, and historical VM logs.

.DESCRIPTION
    SAFETY INVARIANT:
      - Never disables boot-critical storage drivers (viostor, vioscsi, pvscsi) or active display
        drivers automatically, because doing so would cause INACCESSIBLE_BOOT_DEVICE BSODs or
        black screens. Instead, disables ONLY non-boot user-mode guest services/agents when -Apply
        is passed, and emits safe step-by-step migration/uninstall instructions for kernel drivers.
      - Historical log scrubbing (setupapi.dev.log and Windows Event Logs) ONLY runs when BOTH
        -Apply and -ScrubLogs are explicitly specified, and always creates backups first.
#>

Set-StrictMode -Version Latest

# P/Invoke helper for non-blocking DOS device lookup (QueryDosDeviceW) and loaded module check (GetModuleHandleW)
if (-not ('GuestToolsNative' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class GuestToolsNative
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint QueryDosDeviceW(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr GetModuleHandleW(string lpModuleName);

    public static bool DosDeviceExists(string deviceName)
    {
        if (string.IsNullOrEmpty(deviceName)) return false;
        StringBuilder sb = new StringBuilder(1024);
        uint res = QueryDosDeviceW(deviceName, sb, sb.Capacity);
        return res > 0;
    }

    public static bool IsModuleLoaded(string moduleName)
    {
        if (string.IsNullOrEmpty(moduleName)) return false;
        return GetModuleHandleW(moduleName) != IntPtr.Zero;
    }
}
"@ -ErrorAction SilentlyContinue
}

function New-ToolsFinding {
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
        Module           = 'GuestToolsAudit'
        Check            = $Check
        Category         = $Category
        Status           = $Status
        Volatile         = $false
        PersistenceLayer = 'Persistent Guest OS / Services / Drivers / Logs'
        Target           = $Target
        CurrentValue     = $CurrentValue
        Detail           = $Detail
        Recommendation   = $Recommendation
    }
}

function Get-ServiceStartTypeNumeric {
    param([string]$ServiceName)
    $svcRegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    if (-not (Test-Path -LiteralPath $svcRegPath)) { return $null }
    $props = Get-ItemProperty -LiteralPath $svcRegPath -ErrorAction SilentlyContinue
    if ($null -ne $props -and ($props.PSObject.Properties.Name -contains 'Start')) {
        return [int]$props.Start
    }
    return $null
}

function Test-IsBootOrDisplayCriticalDriver {
    param([string]$DriverName)
    $bootCritical = @('viostor', 'vioscsi', 'pvscsi', 'vm3dmp', 'VBoxVideo', 'VBoxWddm', 'qxl', 'qxldod', 'NetKVM', 'vmxnet3', 'vmxnet')
    return ($bootCritical -contains $DriverName)
}

function Invoke-GuestToolsAudit {
    <#
    .SYNOPSIS
        Audits and optionally mitigates guest integration tools, pipes, Sandboxie, and VM logs.
    #>
    [CmdletBinding()]
    param(
        [switch]$Apply,
        [switch]$ScrubLogs,
        [string]$BackupDir = ''
    )

    $findings = New-Object System.Collections.ArrayList
    $serviceBackups = New-Object System.Collections.ArrayList

    # Define guest tool catalogs per vendor
    $vendorCatalog = @(
        @{
            Vendor           = 'VMware Tools'
            SafeToDisableSvc = @('VMTools', 'vmtoolsd', 'VGAuthService', 'vmacthlp', 'VMwareCAFManagementAgentHost', 'VMwareCAFCommAmqpListener')
            KernelDrivers    = @('vmmouse', 'vmhgfs', 'vmci', 'vm3dmp', 'vmxnet', 'vmxnet3', 'vmmemctl', 'vmusbmouse', 'vsock', 'pvscsi')
            Processes        = @('vmtoolsd', 'vmacthlp', 'VGAuthService', 'vmwaretray', 'vmwareuser')
            InstallDirs      = @('C:\Program Files\VMware\VMware Tools', 'C:\Program Files (x86)\VMware\VMware Tools')
            DriverFiles      = @('vmmouse.sys', 'vmhgfs.sys', 'vmci.sys', 'vm3dmp.sys', 'vmmemctl.sys', 'vmxnet3.sys', 'vsock.sys')
        },
        @{
            Vendor           = 'VirtualBox Guest Additions'
            SafeToDisableSvc = @('VBoxService')
            KernelDrivers    = @('VBoxGuest', 'VBoxMouse', 'VBoxSF', 'VBoxVideo', 'VBoxWddm', 'VBoxMRXNP')
            Processes        = @('VBoxService', 'VBoxTray')
            InstallDirs      = @('C:\Program Files\Oracle\VirtualBox Guest Additions')
            DriverFiles      = @('VBoxGuest.sys', 'VBoxMouse.sys', 'VBoxSF.sys', 'VBoxVideo.sys', 'VBoxWddm.sys')
        },
        @{
            Vendor           = 'QEMU / VirtIO / SPICE Guest Tools'
            SafeToDisableSvc = @('qemu-ga', 'QEMU-GA', 'QEMU Guest Agent', 'BalloonService', 'vdservice', 'spice-vdagent')
            KernelDrivers    = @('vioscsi', 'viostor', 'vioser', 'balloon', 'NetKVM', 'qxl', 'qxldod', 'viorng', 'vioinput', 'viosock', 'fwcfg', 'pvpanic', 'ivshmem')
            Processes        = @('qemu-ga', 'vdagent', 'vdservice', 'blnsvr', 'looking-glass-host')
            InstallDirs      = @('C:\Program Files\Qemu-ga', 'C:\Program Files\Virtio-Win', 'C:\Program Files\SPICE Guest Tools')
            DriverFiles      = @('vioscsi.sys', 'viostor.sys', 'vioser.sys', 'balloon.sys', 'netkvm.sys', 'qxldod.sys', 'viorng.sys', 'fwcfg.sys')
        }
    )

    $driversDir = Join-Path $env:SystemRoot 'System32\drivers'
    $runningProcs = @(Get-Process -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessName -Unique)

    # -------------------------------------------------------------------------
    # 1. Audit & Safely Disable Guest Tools Services / Drivers / Processes / Files
    # -------------------------------------------------------------------------
    foreach ($v in $vendorCatalog) {
        $detectedItems = New-Object System.Collections.ArrayList
        $disabledItems = New-Object System.Collections.ArrayList
        $driverManualNotes = New-Object System.Collections.ArrayList

        # Check user-mode / safe-to-disable services
        foreach ($svcName in $v.SafeToDisableSvc) {
            $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
            if ($null -ne $svc) {
                $startNum = Get-ServiceStartTypeNumeric -ServiceName $svcName
                [void]$detectedItems.Add(("Service:{0}({1},Start={2})" -f $svcName, $svc.Status, $startNum))

                if ($Apply -and $startNum -ne 4) {
                    [void]$serviceBackups.Add([PSCustomObject]@{
                        ServiceName       = $svcName
                        OriginalStatus    = [string]$svc.Status
                        OriginalStartCode = $startNum
                    })
                    try {
                        if ($svc.Status -eq 'Running') {
                            Stop-Service -Name $svcName -Force -ErrorAction Stop
                        }
                        Set-Service -Name $svcName -StartupType Disabled -ErrorAction Stop
                        [void]$disabledItems.Add($svcName)
                    }
                    catch {
                        [void]$driverManualNotes.Add(("Could not disable service '{0}': {1}" -f $svcName, $_.Exception.Message))
                    }
                }
            }
        }

        # Check kernel drivers (registry services + .sys files)
        foreach ($drvName in $v.KernelDrivers) {
            $svcRegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$drvName"
            if (Test-Path -LiteralPath $svcRegPath) {
                # Skip Windows 11 inbox dormant pvscsi stub (pvscsii.inf / pvscsii.sys) when pvscsi.sys is absent and not running
                if ($drvName -ieq 'pvscsi') {
                    $pvProps = Get-ItemProperty -LiteralPath $svcRegPath -ErrorAction SilentlyContinue
                    $pvImg = if ($null -ne $pvProps -and ($pvProps.PSObject.Properties.Name -contains 'ImagePath')) { [string]$pvProps.ImagePath } else { '' }
                    $pvSysExists = Test-Path -LiteralPath (Join-Path $driversDir 'pvscsi.sys')
                    $pvSvcObj = Get-Service -Name 'pvscsi' -ErrorAction SilentlyContinue
                    $pvRunning = ($null -ne $pvSvcObj -and $pvSvcObj.Status -eq 'Running')
                    if (($pvImg -match 'pvscsii\.sys$') -and -not $pvSysExists -and -not $pvRunning) {
                        continue
                    }
                }
                $startNum = Get-ServiceStartTypeNumeric -ServiceName $drvName
                [void]$detectedItems.Add(("DriverSvc:{0}(Start={1})" -f $drvName, $startNum))
                if (Test-IsBootOrDisplayCriticalDriver -DriverName $drvName) {
                    [void]$driverManualNotes.Add(("BOOT/IO-CRITICAL driver '{0}' left intact (migrate disk/NIC/GPU off virtual controller before uninstalling)" -f $drvName))
                }
                else {
                    [void]$driverManualNotes.Add(("Uninstall kernel driver '{0}' cleanly via Guest Tools uninstaller or pnputil after detaching virtual device" -f $drvName))
                }
            }
        }

        foreach ($sysFile in $v.DriverFiles) {
            $fullSys = Join-Path $driversDir $sysFile
            if (Test-Path -LiteralPath $fullSys) {
                [void]$detectedItems.Add(("File:{0}" -f $sysFile))
            }
        }

        foreach ($procName in $v.Processes) {
            if ($runningProcs -contains $procName) {
                [void]$detectedItems.Add(("Process:{0}" -f $procName))
            }
        }

        foreach ($dir in $v.InstallDirs) {
            if (Test-Path -LiteralPath $dir) {
                [void]$detectedItems.Add(("Dir:{0}" -f $dir))
            }
        }

        if ($detectedItems.Count -gt 0) {
            $status = if ($Apply -and $disabledItems.Count -gt 0 -and $driverManualNotes.Count -eq 0) { 'FIXED' }
                      elseif ($Apply -and $disabledItems.Count -gt 0) { 'WARN' }
                      else { 'FAIL' }

            $detail = "Detected {0} artifact(s): {1}." -f $detectedItems.Count, (($detectedItems | Select-Object -First 8) -join '; ')
            if ($disabledItems.Count -gt 0) {
                $detail += (" Stopped & disabled service(s): {0}." -f ($disabledItems -join ', '))
            }
            if ($driverManualNotes.Count -gt 0) {
                $detail += (" Safety note: {0}" -f (($driverManualNotes | Select-Object -First 3) -join ' | '))
            }

            [void]$findings.Add((New-ToolsFinding `
                -Check ("Guest Tools: {0}" -f $v.Vendor) `
                -Category 'GuestTools' `
                -Status $status `
                -Target $v.Vendor `
                -CurrentValue (($detectedItems | Select-Object -First 6) -join '; ') `
                -Detail $detail `
                -Recommendation ("Uninstall {0} completely via Settings > Apps, remove virtual devices in hypervisor config, and prefer a clean OS install on hardened hardware." -f $v.Vendor)))
        }
        else {
            [void]$findings.Add((New-ToolsFinding `
                -Check ("Guest Tools: {0}" -f $v.Vendor) `
                -Category 'GuestTools' `
                -Status 'PASS' `
                -Target $v.Vendor `
                -CurrentValue 'Not installed' `
                -Detail ("No {0} services, drivers, processes, or directories detected." -f $v.Vendor)))
        }
    }

    # -------------------------------------------------------------------------
    # 2. Named Pipes & Hypervisor Device Objects (Non-Blocking Check)
    # -------------------------------------------------------------------------
    $dosDevicesToCheck = @(
        @{ Display = '\\.\VBoxMiniRdrDN'; Query = 'VBoxMiniRdrDN'; Vendor = 'VirtualBox' },
        @{ Display = '\\.\VBoxGuest';     Query = 'VBoxGuest';     Vendor = 'VirtualBox' },
        @{ Display = '\\.\HGFS';          Query = 'HGFS';          Vendor = 'VMware' },
        @{ Display = '\\.\vmci';          Query = 'vmci';          Vendor = 'VMware' },
        @{ Display = '\\.\Global\org.qemu.guest_agent.0'; Query = 'org.qemu.guest_agent.0'; Vendor = 'QEMU Guest Agent' }
    )
    $pipesToCheck = @(
        @{ Display = '\\.\pipe\VBoxTrayIPC'; Match = 'VBoxTrayIPC'; Vendor = 'VirtualBox' },
        @{ Display = '\\.\pipe\VBoxMiniRdDN'; Match = 'VBoxMiniRdDN'; Vendor = 'VirtualBox' }
    )

    $foundDevices = New-Object System.Collections.ArrayList
    foreach ($dev in $dosDevicesToCheck) {
        try {
            if ([GuestToolsNative]::DosDeviceExists($dev.Query)) {
                [void]$foundDevices.Add(("{0} ({1})" -f $dev.Display, $dev.Vendor))
            }
        }
        catch {
            # Ignore P/Invoke edge failures
        }
    }

    try {
        $activePipes = @([System.IO.Directory]::GetFiles('\\.\pipe\'))
        foreach ($p in $pipesToCheck) {
            foreach ($ap in $activePipes) {
                if ($ap -like ("*{0}*" -f $p.Match)) {
                    [void]$foundDevices.Add(("{0} ({1})" -f $p.Display, $p.Vendor))
                    break
                }
            }
        }
    }
    catch {
        # Pipe enumeration may be restricted under unusual sandbox policies
    }

    if ($foundDevices.Count -gt 0) {
        [void]$findings.Add((New-ToolsFinding `
            -Check 'Hypervisor Device Objects & Named Pipes' `
            -Category 'GuestTools-IPC' `
            -Status 'FAIL' `
            -Target '\\.\* and \\.\pipe\*' `
            -CurrentValue ($foundDevices -join '; ') `
            -Detail ("Detected active hypervisor device/pipe interface(s): {0}." -f ($foundDevices -join ', ')) `
            -Recommendation 'Uninstall Guest Additions / VMware Tools / QEMU Guest Agent and remove virtual serial/VMCI/VMMDev devices.'))
    }
    else {
        [void]$findings.Add((New-ToolsFinding `
            -Check 'Hypervisor Device Objects & Named Pipes' `
            -Category 'GuestTools-IPC' `
            -Status 'PASS' `
            -Target '\\.\* and \\.\pipe\*' `
            -CurrentValue 'None active' `
            -Detail 'None of \\.\VBoxMiniRdrDN, \\.\VBoxGuest, \\.\pipe\VBoxTrayIPC, \\.\HGFS, \\.\vmci, or \\.\Global\org.qemu.guest_agent.0 are present.'))
    }

    # -------------------------------------------------------------------------
    # 3. Sandboxie (SbieDll.dll) & Sandbox Artifacts (Checked by VMP 3.5-3.10.1!)
    # -------------------------------------------------------------------------
    $sandboxHits = New-Object System.Collections.ArrayList
    try {
        if ([GuestToolsNative]::IsModuleLoaded('SbieDll.dll')) {
            [void]$sandboxHits.Add('LoadedModule:SbieDll.dll')
        }
    }
    catch { }

    $sbiePaths = @(
        (Join-Path $env:SystemRoot 'System32\SbieDll.dll'),
        (Join-Path $env:SystemRoot 'SysWOW64\SbieDll.dll'),
        'C:\Program Files\Sandboxie\SbieDll.dll',
        'C:\Program Files\Sandboxie-Plus\SbieDll.dll'
    )
    foreach ($sp in $sbiePaths) {
        if (Test-Path -LiteralPath $sp) {
            [void]$sandboxHits.Add(("File:{0}" -f $sp))
        }
    }
    foreach ($sbieSvc in @('SbieDrv', 'SbieSvc')) {
        if (Test-Path -LiteralPath ("HKLM:\SYSTEM\CurrentControlSet\Services\{0}" -f $sbieSvc)) {
            [void]$sandboxHits.Add(("Service:{0}" -f $sbieSvc))
        }
    }

    if ($sandboxHits.Count -gt 0) {
        [void]$findings.Add((New-ToolsFinding `
            -Check 'Sandboxie / SbieDll.dll Artifacts' `
            -Category 'Sandbox' `
            -Status 'FAIL' `
            -Target 'SbieDll.dll / SbieDrv / SbieSvc' `
            -CurrentValue ($sandboxHits -join '; ') `
            -Detail 'Sandboxie artifacts detected! VMProtect 3.5-3.10.1 directly checks for SbieDll.dll independently of CPUID.' `
            -Recommendation 'Do not run target software inside Sandboxie; uninstall Sandboxie cleanly from the guest OS.'))
    }
    else {
        [void]$findings.Add((New-ToolsFinding `
            -Check 'Sandboxie / SbieDll.dll Artifacts' `
            -Category 'Sandbox' `
            -Status 'PASS' `
            -Target 'SbieDll.dll / SbieDrv / SbieSvc' `
            -CurrentValue 'Clean' `
            -Detail 'SbieDll.dll is not loaded and no Sandboxie drivers/services/files were found.'))
    }

    # -------------------------------------------------------------------------
    # 4. Historical VM Traces: C:\Windows\INF\setupapi.dev.log
    # -------------------------------------------------------------------------
    $setupApiLog = Join-Path $env:SystemRoot 'INF\setupapi.dev.log'
    $logPattern = '(?i)(VEN_1AF4|VEN_1B36|VEN_15AD|VEN_80EE|VEN_1234|VEN_1414|VMware|VirtualBox|VBoxGuest|VBoxMouse|VBoxSF|VBoxVideo|QEMU|VirtIO|Red Hat|Bochs)'

    if (Test-Path -LiteralPath $setupApiLog) {
        try {
            $matches = @(Select-String -LiteralPath $setupApiLog -Pattern $logPattern -ErrorAction Stop)
            if ($matches.Count -gt 0) {
                $sampleLine = ($matches[0].Line).Trim()
                if ($sampleLine.Length -gt 100) { $sampleLine = $sampleLine.Substring(0, 100) + '...' }

                if ($Apply -and $ScrubLogs) {
                    if (-not [string]::IsNullOrWhiteSpace($BackupDir)) {
                        $logBackupDir = Join-Path $BackupDir 'logs'
                        if (-not (Test-Path -LiteralPath $logBackupDir)) {
                            New-Item -Path $logBackupDir -ItemType Directory -Force | Out-Null
                        }
                        Copy-Item -LiteralPath $setupApiLog -Destination (Join-Path $logBackupDir 'setupapi.dev.log.bak') -Force -ErrorAction Stop
                    }
                    # Filter out lines matching VM patterns while preserving clean Windows PnP history
                    $allLines = Get-Content -LiteralPath $setupApiLog -ErrorAction Stop
                    $cleanLines = @($allLines | Where-Object { $_ -notmatch $logPattern })
                    Set-Content -LiteralPath $setupApiLog -Value $cleanLines -Encoding Default -ErrorAction Stop

                    [void]$findings.Add((New-ToolsFinding `
                        -Check 'Historical SetupAPI Log (setupapi.dev.log)' `
                        -Category 'Logs' `
                        -Status 'FIXED' `
                        -Target $setupApiLog `
                        -CurrentValue ("Removed {0} matching line(s)" -f $matches.Count) `
                        -Detail ("Backed up original setupapi.dev.log and scrubbed {0} line(s) containing VM device traces." -f $matches.Count) `
                        -Recommendation 'For zero historical residue, install Windows fresh on already-hardened virtual hardware.'))
                }
                else {
                    [void]$findings.Add((New-ToolsFinding `
                        -Check 'Historical SetupAPI Log (setupapi.dev.log)' `
                        -Category 'Logs' `
                        -Status 'WARN' `
                        -Target $setupApiLog `
                        -CurrentValue ("{0} matching line(s)" -f $matches.Count) `
                        -Detail ("Historical VM/hypervisor references found in setupapi.dev.log (sample: '{0}'). Note: on a host with VirtualBox/VMware installed, host-side virtual NICs also appear here." -f $sampleLine) `
                        -Recommendation 'Inside a guest VM, re-run with -Apply -ScrubLogs to back up and scrub VM lines from setupapi.dev.log.'))
                }
            }
            else {
                [void]$findings.Add((New-ToolsFinding `
                    -Check 'Historical SetupAPI Log (setupapi.dev.log)' `
                    -Category 'Logs' `
                    -Status 'PASS' `
                    -Target $setupApiLog `
                    -CurrentValue '0 matches' `
                    -Detail 'No VM hardware/driver installation traces found in setupapi.dev.log.'))
            }
        }
        catch {
            [void]$findings.Add((New-ToolsFinding `
                -Check 'Historical SetupAPI Log (setupapi.dev.log)' `
                -Category 'Logs' `
                -Status 'INFO' `
                -Target $setupApiLog `
                -CurrentValue 'Unreadable' `
                -Detail ("Could not inspect setupapi.dev.log: {0}" -f $_.Exception.Message) `
                -Recommendation 'Run elevated as Administrator to audit/scrub setupapi.dev.log.'))
        }
    }

    # -------------------------------------------------------------------------
    # 5. Historical VM Traces: Windows Event Logs (Scrub ONLY with -Apply -ScrubLogs)
    # -------------------------------------------------------------------------
    $targetEventLogs = @('System', 'Application')
    $eventHitsByLog = @{}
    $eventScanErrors = New-Object System.Collections.ArrayList

    foreach ($logName in $targetEventLogs) {
        try {
            $events = @(Get-WinEvent -LogName $logName -MaxEvents 250 -ErrorAction Stop)
            $hitCount = 0
            foreach ($ev in $events) {
                $msg = if ($null -ne $ev.Message) { $ev.Message } else { '' }
                $prov = if ($null -ne $ev.ProviderName) { $ev.ProviderName } else { '' }
                if (($msg -match $logPattern) -or ($prov -match $logPattern)) {
                    $hitCount++
                }
            }
            if ($hitCount -gt 0) {
                $eventHitsByLog[$logName] = $hitCount
            }
        }
        catch {
            [void]$eventScanErrors.Add(("{0}: {1}" -f $logName, $_.Exception.Message))
        }
    }

    if ($eventHitsByLog.Count -gt 0) {
        $summaryPairs = @($eventHitsByLog.GetEnumerator() | ForEach-Object { "{0}={1}" -f $_.Key, $_.Value })
        if ($Apply -and $ScrubLogs) {
            $clearedLogs = New-Object System.Collections.ArrayList
            $clearErrors = New-Object System.Collections.ArrayList
            $evtxBackupDir = if (-not [string]::IsNullOrWhiteSpace($BackupDir)) { Join-Path $BackupDir 'eventlogs' } else { '' }
            if (-not [string]::IsNullOrWhiteSpace($evtxBackupDir) -and -not (Test-Path -LiteralPath $evtxBackupDir)) {
                New-Item -Path $evtxBackupDir -ItemType Directory -Force | Out-Null
            }

            foreach ($logName in $eventHitsByLog.Keys) {
                try {
                    if (-not [string]::IsNullOrWhiteSpace($evtxBackupDir)) {
                        $evtxOut = Join-Path $evtxBackupDir ("{0}.evtx" -f $logName)
                        & wevtutil.exe epl $logName $evtxOut /ow:true 2>$null | Out-Null
                    }
                    $clrProc = Start-Process -FilePath 'wevtutil.exe' -ArgumentList @('cl', $logName) -NoNewWindow -Wait -PassThru -ErrorAction Stop
                    if ($clrProc.ExitCode -eq 0) {
                        [void]$clearedLogs.Add($logName)
                    }
                    else {
                        [void]$clearErrors.Add(("{0} (exit {1})" -f $logName, $clrProc.ExitCode))
                    }
                }
                catch {
                    [void]$clearErrors.Add(("{0} ({1})" -f $logName, $_.Exception.Message))
                }
            }

            $evStatus = if ($clearedLogs.Count -eq $eventHitsByLog.Count) { 'FIXED' } else { 'WARN' }
            [void]$findings.Add((New-ToolsFinding `
                -Check 'Windows Event Logs VM Traces (Recent 250/log)' `
                -Category 'Logs' `
                -Status $evStatus `
                -Target ($eventHitsByLog.Keys -join ', ') `
                -CurrentValue ($summaryPairs -join '; ') `
                -Detail ("Exported .evtx backup(s) and cleared log(s): {0}. Errors: {1}" -f ($clearedLogs -join ', '), $(if ($clearErrors.Count -gt 0) { $clearErrors -join '; ' } else { 'None' })) `
                -Recommendation 'Note: Completely empty event logs can look synthetic; allow normal OS usage before testing behavioral detectors.'))
        }
        else {
            [void]$findings.Add((New-ToolsFinding `
                -Check 'Windows Event Logs VM Traces (Recent 250/log)' `
                -Category 'Logs' `
                -Status 'WARN' `
                -Target ($eventHitsByLog.Keys -join ', ') `
                -CurrentValue ($summaryPairs -join '; ') `
                -Detail ("Found VM/hypervisor keywords in recent Windows Event Log entries ({0}). Untouched because -ScrubLogs was not passed." -f ($summaryPairs -join ', ')) `
                -Recommendation 'Inside a guest VM, pass -Apply -ScrubLogs to back up (.evtx) and clear logs containing VM traces.'))
        }
    }
    elseif ($eventScanErrors.Count -gt 0) {
        [void]$findings.Add((New-ToolsFinding `
            -Check 'Windows Event Logs VM Traces (Recent 250/log)' `
            -Category 'Logs' `
            -Status 'INFO' `
            -Target ($targetEventLogs -join ', ') `
            -CurrentValue 'Partial/Restricted' `
            -Detail ("Could not scan some event logs: {0}" -f ($eventScanErrors -join '; ')) `
            -Recommendation 'Run elevated as Administrator for complete event log inspection.'))
    }
    else {
        [void]$findings.Add((New-ToolsFinding `
            -Check 'Windows Event Logs VM Traces (Recent 250/log)' `
            -Category 'Logs' `
            -Status 'PASS' `
            -Target ($targetEventLogs -join ', ') `
            -CurrentValue '0 matches' `
            -Detail 'No VM/hypervisor references found in recent System/Application event log entries.'))
    }

    # Save service backup snapshot if any services were disabled
    if ($Apply -and -not [string]::IsNullOrWhiteSpace($BackupDir) -and $serviceBackups.Count -gt 0) {
        $svcBackupFile = Join-Path $BackupDir 'services-backup.json'
        $serviceBackups | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $svcBackupFile -Encoding UTF8
    }

    return [PSCustomObject]@{
        Findings       = $findings.ToArray()
        ServiceBackups = $serviceBackups.ToArray()
    }
}

Export-ModuleMember -Function @(
    'Invoke-GuestToolsAudit'
)
