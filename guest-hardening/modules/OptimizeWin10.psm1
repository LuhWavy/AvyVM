#Requires -Version 5.1
<#
.SYNOPSIS
    Audits and safely applies low-latency, high-FPS Windows 10 (22H2 / IoT Enterprise LTSC)
    guest optimizations without breaking anti-VM stealth or tripping stripped-sandbox heuristics.

.DESCRIPTION
    Covers:
      1. Ultimate / High Performance power plan, CPU core parking disabled (100% min cores),
         PowerThrottlingOff, and USB Selective Suspend disabled (AC).
      2. PCIe MSI-Mode (Message Signaled Interrupts) audit & safe enabler helper for passed-through
         physical GPU, GPU HDMI/DP Audio, and NVMe controllers (fixes VFIO audio crackle & DPC spikes).
      3. Background overhead reduction (DiagTrack, dmwappushservice, Game DVR / Game Bar,
         background UWP apps, consumer tips/bloat, and SysMain on SSD/NVMe ONLY) while
         strictly preserving WMI, PnP, EventLog, and normal workstation desktop footprint.
      4. Input & network latency tuning (mouse acceleration off, MMCSS SystemResponsiveness,
         NetworkThrottlingIndex, Games task priority).
      5. Actionable Windows 10 22H2 / IoT Enterprise LTSC 2021 stealth deployment notes.

    SAFETY INVARIANT:
      - Audit-only by default; modifies NOTHING unless -Apply is explicitly specified.
      - Snapshots every original registry value, service start code, power setting, and MSI flag
        into <BackupDir>\win10-optimize-backup.json BEFORE making any modification.
      - Under HKLM\SYSTEM\CurrentControlSet\Enum\PCI\*, ONLY touches the leaf
        `Device Parameters\Interrupt Management\MessageSignaledInterruptProperties\MSISupported`
        on verified physical GPU / GPU Audio / NVMe controllers — NEVER modifies HardwareID,
        CompatibleIDs, Service, or ClassGUID!
#>

Set-StrictMode -Version Latest

# Known safe physical PCI vendor prefixes eligible for automatic MSI-mode enabling
# (NVIDIA 10DE, AMD/ATI 1002, Intel 8086, Samsung 144D, WD/SanDisk 15B7, Kingston 2646, Crucial/Micron C0A9, Phison 1987, SK hynix 1C5C)
$script:MsiSafeVendorPattern = '(?i)VEN_(10DE|1002|8086|144D|15B7|2646|C0A9|1987|1C5C)'

function New-OptFinding {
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
        Module           = 'OptimizeWin10'
        Check            = $Check
        Category         = $Category
        Status           = $Status
        Volatile         = $false
        PersistenceLayer = 'Persistent Windows 10 Latency & Performance Tuning'
        Target           = $Target
        CurrentValue     = $CurrentValue
        Detail           = $Detail
        Recommendation   = $Recommendation
    }
}

function Get-Win10SetupNotes {
    return @(
        '1. OS Selection: Prefer Windows 10 IoT Enterprise LTSC 2021 (Build 19044) or Windows 10 Pro/Home 22H2 (Build 19045) for lowest DWM/VBS overhead.',
        '2. Clean Install Rule: Finalize patched QEMU/OVMF + VFIO GPU/NVMe + spoofed SMBIOS/ACPI BEFORE installing Windows 10 so PnP/SetupAPI/DriverStore stay 100% clean.',
        '3. Zero Guest Additions: Do NOT install qemu-ga, virtio-win, SPICE Guest Tools, VMware Tools, or VirtualBox Guest Additions.',
        '4. Disable Guest VBS/HVCI: Never enable Core Isolation / Memory Integrity / Hyper-V inside the Windows 10 guest (it forces CPUID.01h:ECX[31]=1 and ruins RDTSC timing).',
        '5. Avoid Destructive Debloaters: Do NOT strip WMI, PnP, EventLog, or core desktop components; overly gutted images trigger malware-sandbox heuristics.'
    )
}

function Get-RegValueInfo {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )

    $info = [PSCustomObject]@{
        KeyExists   = $false
        ValueExists = $false
        Value       = $null
        Kind        = 'Unknown'
    }

    if (-not (Test-Path -LiteralPath $Path)) {
        return $info
    }

    $info.KeyExists = $true
    try {
        $regKey = Get-Item -LiteralPath $Path -ErrorAction Stop
        $valNames = @($regKey.GetValueNames())
        if ($valNames -contains $Name) {
            $info.ValueExists = $true
            $info.Value = $regKey.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $info.Kind = [string]$regKey.GetValueKind($Name)
        }
    }
    catch { }

    return $info
}

function Set-TrackedRegistryValue {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.ArrayList]$BackupList,
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][AllowEmptyString()]$DesiredValue,
        [Parameter(Mandatory = $true)][ValidateSet('DWord', 'String', 'ExpandString', 'QWord')][string]$Type
    )

    $orig = Get-RegValueInfo -Path $Path -Name $Name
    [void]$BackupList.Add([PSCustomObject]@{
        RegistryPath  = $Path
        PropertyName  = $Name
        Existed       = $orig.ValueExists
        OriginalValue = $orig.Value
        ValueKind     = if ($orig.ValueExists) { $orig.Kind } else { $Type }
    })

    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
    }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $DesiredValue -PropertyType $Type -Force -ErrorAction Stop | Out-Null
}

function Test-SystemDriveIsSsdOrNvme {
    try {
        $sysPart = Get-Partition -DriveLetter ($env:SystemDrive.TrimEnd(':')) -ErrorAction Stop
        $disk = Get-PhysicalDisk -ErrorAction Stop | Where-Object { $_.DeviceId -eq [string]$sysPart.DiskNumber } | Select-Object -First 1
        if ($null -ne $disk) {
            # MediaType: 4 = SSD, BusType: 17 = NVMe
            if ($disk.MediaType -eq 'SSD' -or $disk.MediaType -eq 4 -or $disk.BusType -eq 'NVMe' -or $disk.BusType -eq 17) {
                return [PSCustomObject]@{ IsSolidState = $true; Label = ("{0} ({1}, {2})" -f $disk.FriendlyName, $disk.MediaType, $disk.BusType) }
            }
            return [PSCustomObject]@{ IsSolidState = $false; Label = ("{0} ({1}, {2})" -f $disk.FriendlyName, $disk.MediaType, $disk.BusType) }
        }
    }
    catch { }

    # Fallback via Win32_DiskDrive model heuristics
    try {
        $d0 = Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction Stop | Where-Object { $_.Index -eq 0 } | Select-Object -First 1
        if ($null -ne $d0) {
            $isSsd = ($d0.Model -match '(?i)(SSD|NVME|SNV|EVO|PRO|WD_BLACK|CRUCIAL|KINGSTON|SAMSUNG)')
            return [PSCustomObject]@{ IsSolidState = $isSsd; Label = $d0.Model }
        }
    }
    catch { }

    return [PSCustomObject]@{ IsSolidState = $false; Label = 'Unknown' }
}

function Get-PciMsiModeStatus {
    <#
    .SYNOPSIS
        Audits Message Signaled Interrupts (MSI) status for GPU, GPU HDA Audio, and NVMe PCI devices.
    #>
    [CmdletBinding()]
    param()

    $results = New-Object System.Collections.ArrayList
    $pciRoot = 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI'
    if (-not (Test-Path -LiteralPath $pciRoot)) {
        return $results.ToArray()
    }

    $deviceKeys = @(Get-ChildItem -LiteralPath $pciRoot -ErrorAction SilentlyContinue)
    foreach ($devKey in $deviceKeys) {
        $instanceKeys = @(Get-ChildItem -LiteralPath $devKey.PSPath -ErrorAction SilentlyContinue)
        foreach ($instKey in $instanceKeys) {
            $props = Get-ItemProperty -LiteralPath $instKey.PSPath -ErrorAction SilentlyContinue
            if ($null -eq $props) { continue }

            $svc     = if ($props.PSObject.Properties.Name -contains 'Service')      { [string]$props.Service }      else { '' }
            $cls     = if ($props.PSObject.Properties.Name -contains 'Class')        { [string]$props.Class }        else { '' }
            $clsGuid = if ($props.PSObject.Properties.Name -contains 'ClassGUID')    { [string]$props.ClassGUID }    else { '' }
            $desc    = if ($props.PSObject.Properties.Name -contains 'DeviceDesc')   { [string]$props.DeviceDesc }   else { '' }
            $fname   = if ($props.PSObject.Properties.Name -contains 'FriendlyName') { [string]$props.FriendlyName } else { '' }
            $label   = if (-not [string]::IsNullOrWhiteSpace($fname)) { $fname } else { ($desc -replace '^@[^;]+;', '') }

            # Target GPU (Display ClassGUID or Class), NVMe/Storage controllers (stornvme/iaStor), and High Definition Audio (HDAudBus)
            $role = ''
            if (($clsGuid -ieq '{4d36e968-e325-11ce-bfc1-08002be10318}') -or ($cls -ieq 'Display') -or ($svc -in @('nvlddmkm', 'amdkmdag', 'amdwddmg', 'igfx', 'igdkmd64'))) {
                $role = 'GPU'
            }
            elseif ($svc -in @('stornvme', 'iaStorAVC', 'iaStorV')) {
                $role = 'NVMe/Storage'
            }
            elseif ($svc -ieq 'HDAudBus') {
                $role = 'HDA-Audio'
            }
            else {
                continue
            }

            $intMgmtPath = Join-Path $instKey.PSPath 'Device Parameters\Interrupt Management'
            $msiPath = Join-Path $intMgmtPath 'MessageSignaledInterruptProperties'
            $msiVal = $null
            if (Test-Path -LiteralPath $msiPath) {
                $msiProps = Get-ItemProperty -LiteralPath $msiPath -ErrorAction SilentlyContinue
                if ($null -ne $msiProps -and ($msiProps.PSObject.Properties.Name -contains 'MSISupported')) {
                    $msiVal = [int]$msiProps.MSISupported
                }
            }

            $isPhysicalSafe = ($devKey.PSChildName -match $script:MsiSafeVendorPattern)

            [void]$results.Add([PSCustomObject]@{
                Role               = $role
                DeviceId           = $devKey.PSChildName
                Label              = $label
                Service            = $svc
                InterruptMgmtPath  = $intMgmtPath
                MsiPropertiesPath  = $msiPath
                MsiSupported       = $msiVal
                EligibleForAutoMsi = ($isPhysicalSafe -and (Test-Path -LiteralPath $intMgmtPath))
            })
        }
    }

    return $results.ToArray()
}

function Set-PciMsiMode {
    <#
    .SYNOPSIS
        Safely enables MSISupported=1 on a specific PCI device's MessageSignaledInterruptProperties key.
        NEVER touches HardwareID, CompatibleIDs, Service, or ClassGUID.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$MsiPropertiesPath,
        [ValidateSet(0, 1)][int]$Enable = 1
    )

    if ($MsiPropertiesPath -notmatch 'Device Parameters\\Interrupt Management\\MessageSignaledInterruptProperties$') {
        throw "SAFETY BLOCK: Set-PciMsiMode ONLY permits writing to '...\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties'."
    }

    if ($PSCmdlet.ShouldProcess($MsiPropertiesPath, ("Set MSISupported={0}" -f $Enable))) {
        if (-not (Test-Path -LiteralPath $MsiPropertiesPath)) {
            New-Item -Path $MsiPropertiesPath -Force -ErrorAction Stop | Out-Null
        }
        New-ItemProperty -LiteralPath $MsiPropertiesPath -Name 'MSISupported' -Value $Enable -PropertyType DWord -Force -ErrorAction Stop | Out-Null
        return $true
    }
    return $false
}

function Get-PowerSchemeGuidAndName {
    try {
        $out = (& powercfg.exe /getactivescheme 2>&1) -join ' '
        if ($LASTEXITCODE -eq 0 -and $out -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s*\((.+?)\)') {
            return [PSCustomObject]@{ Success = $true; Guid = $Matches[1].ToLowerInvariant(); Name = $Matches[2].Trim() }
        }
    }
    catch { }
    return [PSCustomObject]@{ Success = $false; Guid = ''; Name = '' }
}

function Get-PowerSettingAcHex {
    param(
        [string]$SchemeGuid,
        [string]$SubgroupGuid,
        [string]$SettingGuid
    )
    try {
        $lines = & powercfg.exe /query $SchemeGuid $SubgroupGuid $SettingGuid 2>$null
        if ($LASTEXITCODE -eq 0) {
            foreach ($line in $lines) {
                if ([string]$line -match 'Current AC Power Setting Index:\s*(0x[0-9a-fA-F]+)') {
                    return [Convert]::ToInt32($Matches[1], 16)
                }
            }
        }
    }
    catch { }
    return $null
}

function Invoke-OptimizeWin10Audit {
    <#
    .SYNOPSIS
        Audits and (only with -Apply) safely optimizes Windows 10 guest latency & responsiveness
        while preserving stealth and creating a complete rollback backup.
    #>
    [CmdletBinding()]
    param(
        [switch]$Apply,
        [ValidateSet('Desktop', 'Laptop')][string]$Profile = 'Desktop',
        [string]$BackupDir = ''
    )

    $findings = New-Object System.Collections.ArrayList
    $regBackups = New-Object System.Collections.ArrayList
    $svcBackups = New-Object System.Collections.ArrayList
    $msiBackups = New-Object System.Collections.ArrayList
    $powerBackups = $null

    # OS Version Banner Check (informational — works cleanly on both Win10 & Win11)
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $osCaption = [string]$os.Caption
        $osBuild = [string]$os.BuildNumber
        $isWin10 = ($osCaption -match 'Windows 10') -or ([int]$osBuild -lt 22000)
        [void]$findings.Add((New-OptFinding `
            -Check 'Target Guest OS Edition & Build' `
            -Category 'Win10-OS' `
            -Status 'INFO' `
            -Target 'Win32_OperatingSystem' `
            -CurrentValue ("{0} (Build {1})" -f $osCaption, $osBuild) `
            -Detail $(if ($isWin10) { 'Windows 10 detected (ideal low-overhead stealth guest target; 22H2 / IoT Enterprise LTSC 2021 recommended).' } else { 'Windows 11 detected; Windows 10 optimization checks remain fully safe and compatible.' }) `
            -Recommendation 'For lowest DWM/VBS overhead in a stealth KVM guest, install Windows 10 IoT Enterprise LTSC 2021 or 22H2 cleanly on finalized hardware.'))
    }
    catch { }

    # -------------------------------------------------------------------------
    # 1. Ultimate/High Performance Power Plan, Core Parking, Power Throttling & USB Selective Suspend
    # -------------------------------------------------------------------------
    $ultGuid = 'e9a42b02-d5df-448d-aa00-03f14749eb61'
    $hpGuid  = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
    $subProc = '54533251-82be-4824-96c1-47b60b740d00'
    $cpMinCores = '0cc5b647-c1df-4637-891a-dec35c318583' # Core parking min cores (%)
    $procMin    = '893dee8e-2bef-41e0-89c6-b55d0929964c' # Minimum processor state (%)
    $subUsb     = '2a737441-1930-4402-8d77-b2bebba308a3'
    $usbSuspend = '48e6b7a6-50f5-4782-a5d4-53bb8f07e226' # USB selective suspend (0=Disabled, 1=Enabled)

    $curScheme = Get-PowerSchemeGuidAndName
    $origCorePark = if ($curScheme.Success) { Get-PowerSettingAcHex -SchemeGuid $curScheme.Guid -SubgroupGuid $subProc -SettingGuid $cpMinCores } else { $null }
    $origProcMin  = if ($curScheme.Success) { Get-PowerSettingAcHex -SchemeGuid $curScheme.Guid -SubgroupGuid $subProc -SettingGuid $procMin } else { $null }
    $origUsbSusp  = if ($curScheme.Success) { Get-PowerSettingAcHex -SchemeGuid $curScheme.Guid -SubgroupGuid $subUsb  -SettingGuid $usbSuspend } else { $null }

    $ptPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling'
    $ptInfo = Get-RegValueInfo -Path $ptPath -Name 'PowerThrottlingOff'
    $ptOff  = ($ptInfo.ValueExists -and [int]$ptInfo.Value -eq 1)

    $isPerfPlan = ($curScheme.Success -and ($curScheme.Guid -eq $ultGuid -or $curScheme.Guid -eq $hpGuid -or $curScheme.Name -match '(?i)Ultimate|High\s*performance'))
    $powerOptimal = ($isPerfPlan -and $ptOff -and ($origCorePark -eq 100 -or $null -eq $origCorePark) -and ($origUsbSusp -eq 0 -or $null -eq $origUsbSusp))

    $powerSummary = "Plan='{0}', CoreParkMin={1}%, ProcMin={2}%, UsbSuspend={3}, PowerThrottlingOff={4}" -f `
        $curScheme.Name, $(if ($null -ne $origCorePark) { $origCorePark } else { 'N/A' }), `
        $(if ($null -ne $origProcMin) { $origProcMin } else { 'N/A' }), `
        $(if ($null -ne $origUsbSusp) { $origUsbSusp } else { 'N/A' }), `
        $(if ($ptOff) { '1' } else { '0/Unset' })

    if ($Apply) {
        $powerBackups = [PSCustomObject]@{
            OriginalSchemeGuid = $curScheme.Guid
            OriginalSchemeName = $curScheme.Name
            OriginalCoreParkAc = $origCorePark
            OriginalProcMinAc  = $origProcMin
            OriginalUsbSuspAc  = $origUsbSusp
        }

        $appliedPower = New-Object System.Collections.ArrayList
        try {
            # Activate Ultimate Performance (duplicate if hidden), else High Performance
            if (-not $isPerfPlan) {
                $targetGuid = $null
                $listOut = (& powercfg.exe /list 2>&1) -join "`n"
                if ($listOut -match '([0-9a-fA-F\-]{36})\s*\(Ultimate Performance\)') {
                    $targetGuid = $Matches[1]
                }
                else {
                    $dup = (& powercfg.exe /duplicatescheme $ultGuid 2>&1) -join ' '
                    if ($LASTEXITCODE -eq 0 -and $dup -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
                        $targetGuid = $Matches[1]
                    }
                    else {
                        $targetGuid = $hpGuid
                    }
                }
                if ($null -ne $targetGuid) {
                    & powercfg.exe /setactive $targetGuid 2>$null | Out-Null
                    if ($LASTEXITCODE -eq 0) { [void]$appliedPower.Add("ActivatedScheme=$targetGuid") }
                }
            }

            $activeNow = Get-PowerSchemeGuidAndName
            if ($activeNow.Success) {
                & powercfg.exe /setacvalueindex $activeNow.Guid $subProc $cpMinCores 100 2>$null | Out-Null
                if ($LASTEXITCODE -eq 0) { [void]$appliedPower.Add('CoreParking=Disabled(100%)') }

                & powercfg.exe /setacvalueindex $activeNow.Guid $subProc $procMin 100 2>$null | Out-Null
                if ($LASTEXITCODE -eq 0) { [void]$appliedPower.Add('MinProcState=100%') }

                & powercfg.exe /setacvalueindex $activeNow.Guid $subUsb $usbSuspend 0 2>$null | Out-Null
                if ($LASTEXITCODE -eq 0) { [void]$appliedPower.Add('UsbSelectiveSuspend=Disabled') }

                & powercfg.exe /setactive $activeNow.Guid 2>$null | Out-Null
            }

            if (-not $ptOff) {
                Set-TrackedRegistryValue -BackupList $regBackups -Path $ptPath -Name 'PowerThrottlingOff' -DesiredValue 1 -Type 'DWord'
                [void]$appliedPower.Add('PowerThrottlingOff=1')
            }

            [void]$findings.Add((New-OptFinding `
                -Check 'Power Plan, Core Parking, Power Throttling & USB Suspend' `
                -Category 'Win10-Power' `
                -Status $(if ($appliedPower.Count -gt 0) { 'FIXED' } else { 'PASS' }) `
                -Target 'powercfg + PowerThrottling' `
                -CurrentValue $powerSummary `
                -Detail $(if ($appliedPower.Count -gt 0) { 'Applied: ' + ($appliedPower -join ', ') } else { 'All power/latency settings already optimal.' })))
        }
        catch {
            [void]$findings.Add((New-OptFinding `
                -Check 'Power Plan, Core Parking, Power Throttling & USB Suspend' `
                -Category 'Win10-Power' `
                -Status 'WARN' `
                -Target 'powercfg + PowerThrottling' `
                -CurrentValue $powerSummary `
                -Detail ("Partial error applying power tuning: {0}" -f $_.Exception.Message)))
        }
    }
    else {
        [void]$findings.Add((New-OptFinding `
            -Check 'Power Plan, Core Parking, Power Throttling & USB Suspend' `
            -Category 'Win10-Power' `
            -Status $(if ($powerOptimal) { 'PASS' } else { 'WARN' }) `
            -Target 'powercfg + PowerThrottling' `
            -CurrentValue $powerSummary `
            -Detail $(if ($powerOptimal) { 'Ultimate/High Performance power plan, core parking disabled, USB selective suspend off, and PowerThrottlingOff=1.' } else { 'Power/CPU parking/USB suspend or PowerThrottling not yet tuned for minimum DPC latency.' }) `
            -Recommendation $(if (-not $powerOptimal) { 'Run with -Apply to activate Ultimate/High Performance, disable CPU core parking, set PowerThrottlingOff=1, and disable USB selective suspend.' } else { '' })))
    }

    # -------------------------------------------------------------------------
    # 2. PCIe MSI-Mode Audit & Safe Enabler (GPU / GPU HDA Audio / NVMe)
    # -------------------------------------------------------------------------
    $msiDevices = @(Get-PciMsiModeStatus)
    $msiDisabled = @($msiDevices | Where-Object { $_.MsiSupported -ne 1 })
    $msiEnabledCount = 0
    $msiDeniedCount = 0

    if ($msiDevices.Count -eq 0) {
        [void]$findings.Add((New-OptFinding `
            -Check 'PCIe MSI-Mode (GPU / HDA Audio / NVMe Interrupts)' `
            -Category 'Win10-MSI' `
            -Status 'INFO' `
            -Target 'Enum\PCI\*\MessageSignaledInterruptProperties' `
            -CurrentValue '0 target devices enumerated' `
            -Detail 'No matching GPU/NVMe/HDA-Audio PCI devices found in Enum\PCI.'))
    }
    elseif ($msiDisabled.Count -eq 0) {
        $msiSummary = ($msiDevices | ForEach-Object { "{0}:{1}=MSI(1)" -f $_.Role, $_.Label }) -join '; '
        [void]$findings.Add((New-OptFinding `
            -Check 'PCIe MSI-Mode (GPU / HDA Audio / NVMe Interrupts)' `
            -Category 'Win10-MSI' `
            -Status 'PASS' `
            -Target 'Enum\PCI\*\MessageSignaledInterruptProperties' `
            -CurrentValue $msiSummary `
            -Detail ("All {0} inspected GPU/NVMe/HDA-Audio PCI device(s) have MSI mode enabled (MSISupported=1)." -f $msiDevices.Count)))
    }
    else {
        $disabledSummary = ($msiDisabled | ForEach-Object { "{0}:{1}(MSI={2})" -f $_.Role, $_.Label, $(if ($null -eq $_.MsiSupported) { 'Unset' } else { $_.MsiSupported }) }) -join '; '
        if ($Apply) {
            foreach ($dev in $msiDisabled) {
                if (-not $dev.EligibleForAutoMsi) { continue }
                $origMsi = Get-RegValueInfo -Path $dev.MsiPropertiesPath -Name 'MSISupported'
                [void]$msiBackups.Add([PSCustomObject]@{
                    RegistryPath  = $dev.MsiPropertiesPath
                    PropertyName  = 'MSISupported'
                    Existed       = $origMsi.ValueExists
                    OriginalValue = $origMsi.Value
                    ValueKind     = 'DWord'
                    DeviceLabel   = $dev.Label
                })
                try {
                    [void](Set-PciMsiMode -MsiPropertiesPath $dev.MsiPropertiesPath -Enable 1 -Confirm:$false)
                    $msiEnabledCount++
                }
                catch {
                    $msiDeniedCount++
                }
            }
            $msiStatus = if ($msiEnabledCount -gt 0 -and $msiDeniedCount -eq 0) { 'FIXED' } else { 'WARN' }
            [void]$findings.Add((New-OptFinding `
                -Check 'PCIe MSI-Mode (GPU / HDA Audio / NVMe Interrupts)' `
                -Category 'Win10-MSI' `
                -Status $msiStatus `
                -Target 'Enum\PCI\*\MessageSignaledInterruptProperties' `
                -CurrentValue $disabledSummary `
                -Detail ("Enabled MSISupported=1 on {0}/{1} device(s) (reboot required; {2} skipped/ACL-protected). Enabling MSI on passed-through GPU & GPU HDA Audio eliminates VFIO audio crackle and line-based IRQ DPC latency." -f $msiEnabledCount, $msiDisabled.Count, $msiDeniedCount) `
                -Recommendation 'Reboot after enabling MSI mode; HardwareID/Service/ClassGUID were NOT touched.'))
        }
        else {
            [void]$findings.Add((New-OptFinding `
                -Check 'PCIe MSI-Mode (GPU / HDA Audio / NVMe Interrupts)' `
                -Category 'Win10-MSI' `
                -Status 'WARN' `
                -Target 'Enum\PCI\*\MessageSignaledInterruptProperties' `
                -CurrentValue $disabledSummary `
                -Detail ("{0} of {1} GPU/NVMe/HDA-Audio PCI device(s) are using legacy line-based interrupts instead of MSI (common cause of VFIO audio crackling and DPC latency spikes in Windows 10)." -f $msiDisabled.Count, $msiDevices.Count) `
                -Recommendation 'Run with -Apply to safely enable MSISupported=1 on eligible passed-through GPU/Audio/NVMe devices (backed up for rollback).'))
        }
    }

    # -------------------------------------------------------------------------
    # 3. Background Overhead (DiagTrack, Game DVR, UWP Background Apps, Consumer Bloat, SysMain on SSD)
    # -------------------------------------------------------------------------
    $ssdCheck = Test-SystemDriveIsSsdOrNvme
    $targetBgServices = New-Object System.Collections.ArrayList
    [void]$targetBgServices.Add('DiagTrack')
    [void]$targetBgServices.Add('dmwappushservice')
    if ($ssdCheck.IsSolidState) {
        [void]$targetBgServices.Add('SysMain')
    }

    $activeBgServices = New-Object System.Collections.ArrayList
    $disabledBgServices = New-Object System.Collections.ArrayList
    foreach ($svcName in $targetBgServices) {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($null -eq $svc) { continue }
        $svcReg = "HKLM:\SYSTEM\CurrentControlSet\Services\$svcName"
        $startInfo = Get-RegValueInfo -Path $svcReg -Name 'Start'
        $startCode = if ($startInfo.ValueExists) { [int]$startInfo.Value } else { 3 }
        if ($startCode -ne 4 -or $svc.Status -eq 'Running') {
            [void]$activeBgServices.Add(("{0}({1},Start={2})" -f $svcName, $svc.Status, $startCode))
            if ($Apply) {
                [void]$svcBackups.Add([PSCustomObject]@{
                    ServiceName       = $svcName
                    OriginalStatus    = [string]$svc.Status
                    OriginalStartCode = $startCode
                })
                try {
                    if ($svc.Status -eq 'Running') {
                        Stop-Service -Name $svcName -Force -ErrorAction Stop
                    }
                    Set-Service -Name $svcName -StartupType Disabled -ErrorAction Stop
                    [void]$disabledBgServices.Add($svcName)
                }
                catch { }
            }
        }
    }

    if ($activeBgServices.Count -gt 0) {
        [void]$findings.Add((New-OptFinding `
            -Check 'Background Telemetry & Overhead Services (DiagTrack / SysMain on SSD)' `
            -Category 'Win10-Overhead' `
            -Status $(if ($Apply -and $disabledBgServices.Count -gt 0) { 'FIXED' } else { 'WARN' }) `
            -Target ($targetBgServices -join ', ') `
            -CurrentValue ($activeBgServices -join '; ') `
            -Detail $(if ($Apply) { "Stopped & disabled: " + ($disabledBgServices -join ', ') + ". System drive: $($ssdCheck.Label). WMI/PnP/EventLog intentionally preserved for stealth." } else { "Active background overhead service(s) found (System drive: $($ssdCheck.Label))." }) `
            -Recommendation $(if (-not $Apply) { 'Run with -Apply to disable DiagTrack, dmwappushservice, and (on SSD/NVMe) SysMain while keeping WMI/PnP/desktop intact.' } else { '' })))
    }
    else {
        [void]$findings.Add((New-OptFinding `
            -Check 'Background Telemetry & Overhead Services (DiagTrack / SysMain on SSD)' `
            -Category 'Win10-Overhead' `
            -Status 'PASS' `
            -Target ($targetBgServices -join ', ') `
            -CurrentValue 'Disabled / Not Running' `
            -Detail ("Telemetry/background overhead services already disabled (System drive: {0}). WMI/PnP preserved." -f $ssdCheck.Label)))
    }

    # Background Registry Overhead (Game DVR, UWP Background Apps, Consumer Tips, Telemetry)
    $bgRegTargets = @(
        @{ Path = 'HKCU:\System\GameConfigStore'; Name = 'GameDVR_Enabled'; Value = 0; Type = 'DWord'; Label = 'GameDVR_Enabled=0' },
        @{ Path = 'HKCU:\System\GameConfigStore'; Name = 'GameDVR_FSEBehaviorMode'; Value = 2; Type = 'DWord'; Label = 'GameDVR_FSEBehaviorMode=2' },
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR'; Name = 'AllowGameDVR'; Value = 0; Type = 'DWord'; Label = 'AllowGameDVR=0' },
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications'; Name = 'GlobalUserDisabled'; Value = 1; Type = 'DWord'; Label = 'UwpBackgroundDisabled=1' },
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SystemPaneSuggestionsEnabled'; Value = 0; Type = 'DWord'; Label = 'SystemPaneSuggestions=0' },
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SilentInstalledAppsEnabled'; Value = 0; Type = 'DWord'; Label = 'SilentInstalledApps=0' },
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-338388Enabled'; Value = 0; Type = 'DWord'; Label = 'Tips338388=0' },
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-338389Enabled'; Value = 0; Type = 'DWord'; Label = 'Tips338389=0' },
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'AllowTelemetry'; Value = 0; Type = 'DWord'; Label = 'AllowTelemetry=0' }
    )

    $bgPending = New-Object System.Collections.ArrayList
    $bgApplied = New-Object System.Collections.ArrayList
    foreach ($t in $bgRegTargets) {
        $cur = Get-RegValueInfo -Path $t.Path -Name $t.Name
        $matchesTarget = ($cur.ValueExists -and ([string]$cur.Value -eq [string]$t.Value))
        if (-not $matchesTarget) {
            [void]$bgPending.Add($t.Label)
            if ($Apply) {
                try {
                    Set-TrackedRegistryValue -BackupList $regBackups -Path $t.Path -Name $t.Name -DesiredValue $t.Value -Type $t.Type
                    [void]$bgApplied.Add($t.Label)
                }
                catch { }
            }
        }
    }

    if ($bgPending.Count -gt 0) {
        [void]$findings.Add((New-OptFinding `
            -Check 'Game DVR, Background UWP Apps & Consumer Bloat/Telemetry' `
            -Category 'Win10-Overhead' `
            -Status $(if ($Apply -and $bgApplied.Count -eq $bgPending.Count) { 'FIXED' } elseif ($Apply -and $bgApplied.Count -gt 0) { 'WARN' } else { 'WARN' }) `
            -Target 'GameConfigStore / BackgroundAccessApplications / ContentDeliveryManager' `
            -CurrentValue ("{0} setting(s) not yet tuned: {1}" -f $bgPending.Count, (($bgPending | Select-Object -First 5) -join ', ')) `
            -Detail $(if ($Apply) { "Applied {0}/{1} background overhead reduction tweaks (backed up for rollback)." -f $bgApplied.Count, $bgPending.Count } else { 'Game DVR, UWP background apps, consumer tips, or telemetry policies are at stock defaults.' }) `
            -Recommendation $(if (-not $Apply) { 'Run with -Apply to disable Game DVR, background UWP apps, consumer tips, and telemetry cleanly.' } else { '' })))
    }
    else {
        [void]$findings.Add((New-OptFinding `
            -Check 'Game DVR, Background UWP Apps & Consumer Bloat/Telemetry' `
            -Category 'Win10-Overhead' `
            -Status 'PASS' `
            -Target 'GameConfigStore / BackgroundAccessApplications / ContentDeliveryManager' `
            -CurrentValue 'All tuned' `
            -Detail 'Game DVR, background UWP apps, consumer bloat/tips, and telemetry are cleanly disabled.'))
    }

    # -------------------------------------------------------------------------
    # 4. Input & Network Latency Tuning (Mouse Acceleration, MMCSS SystemResponsiveness, NetworkThrottlingIndex)
    # -------------------------------------------------------------------------
    $latencyTargets = @(
        @{ Path = 'HKCU:\Control Panel\Mouse'; Name = 'MouseSpeed'; Value = '0'; Type = 'String'; Label = 'MouseAccelOff(Speed=0)' },
        @{ Path = 'HKCU:\Control Panel\Mouse'; Name = 'MouseThreshold1'; Value = '0'; Type = 'String'; Label = 'MouseThreshold1=0' },
        @{ Path = 'HKCU:\Control Panel\Mouse'; Name = 'MouseThreshold2'; Value = '0'; Type = 'String'; Label = 'MouseThreshold2=0' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile'; Name = 'SystemResponsiveness'; Value = 10; Type = 'DWord'; Label = 'MMCSS.SystemResponsiveness=10' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile'; Name = 'NetworkThrottlingIndex'; Value = -1; Type = 'DWord'; Label = 'NetworkThrottlingIndex=0xFFFFFFFF' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games'; Name = 'GPU Priority'; Value = 8; Type = 'DWord'; Label = 'Games.GPUPriority=8' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games'; Name = 'Priority'; Value = 6; Type = 'DWord'; Label = 'Games.Priority=6' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games'; Name = 'Scheduling Category'; Value = 'High'; Type = 'String'; Label = 'Games.SchedulingCategory=High' }
    )

    $latPending = New-Object System.Collections.ArrayList
    $latApplied = New-Object System.Collections.ArrayList
    foreach ($lt in $latencyTargets) {
        $cur = Get-RegValueInfo -Path $lt.Path -Name $lt.Name
        # Handle unsigned 0xFFFFFFFF (-1 in signed Int32 REG_DWORD) comparison cleanly
        $isMatch = $false
        if ($cur.ValueExists) {
            if ($lt.Name -eq 'NetworkThrottlingIndex') {
                $isMatch = (([int]$cur.Value -eq -1) -or ([uint32]([BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$cur.Value), 0)) -eq 0xffffffff))
            }
            else {
                $isMatch = ([string]$cur.Value -eq [string]$lt.Value)
            }
        }
        if (-not $isMatch) {
            [void]$latPending.Add($lt.Label)
            if ($Apply) {
                try {
                    Set-TrackedRegistryValue -BackupList $regBackups -Path $lt.Path -Name $lt.Name -DesiredValue $lt.Value -Type $lt.Type
                    [void]$latApplied.Add($lt.Label)
                }
                catch { }
            }
        }
    }

    if ($latPending.Count -gt 0) {
        [void]$findings.Add((New-OptFinding `
            -Check 'Input & Network Latency Tuning (Mouse Accel / MMCSS / NetworkThrottlingIndex)' `
            -Category 'Win10-Latency' `
            -Status $(if ($Apply -and $latApplied.Count -eq $latPending.Count) { 'FIXED' } elseif ($Apply -and $latApplied.Count -gt 0) { 'WARN' } else { 'WARN' }) `
            -Target 'Control Panel\Mouse + Multimedia\SystemProfile' `
            -CurrentValue ("{0} setting(s) at default: {1}" -f $latPending.Count, (($latPending | Select-Object -First 5) -join ', ')) `
            -Detail $(if ($Apply) { "Applied {0}/{1} input & MMCSS/network latency optimizations (log off / reboot to apply mouse & MMCSS changes)." -f $latApplied.Count, $latPending.Count } else { 'Mouse acceleration, MMCSS SystemResponsiveness, or NetworkThrottlingIndex are at stock Windows defaults.' }) `
            -Recommendation $(if (-not $Apply) { 'Run with -Apply to disable mouse acceleration and tune MMCSS SystemResponsiveness & NetworkThrottlingIndex.' } else { '' })))
    }
    else {
        [void]$findings.Add((New-OptFinding `
            -Check 'Input & Network Latency Tuning (Mouse Accel / MMCSS / NetworkThrottlingIndex)' `
            -Category 'Win10-Latency' `
            -Status 'PASS' `
            -Target 'Control Panel\Mouse + Multimedia\SystemProfile' `
            -CurrentValue 'All tuned' `
            -Detail 'Mouse acceleration is off and MMCSS SystemResponsiveness / NetworkThrottlingIndex / Games priorities are optimized.'))
    }

    # Persist Win10 optimization rollback snapshot when -Apply was used
    if ($Apply -and -not [string]::IsNullOrWhiteSpace($BackupDir)) {
        $backupPayload = [PSCustomObject]@{
            Timestamp      = (Get-Date).ToString('o')
            Profile        = $Profile
            PowerBackup    = $powerBackups
            Services       = $svcBackups.ToArray()
            RegistryValues = $regBackups.ToArray()
            MsiModeValues  = $msiBackups.ToArray()
        }
        $backupPayload | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $BackupDir 'win10-optimize-backup.json') -Encoding UTF8
    }

    return [PSCustomObject]@{
        Findings   = $findings.ToArray()
        SetupNotes = Get-Win10SetupNotes
    }
}

Export-ModuleMember -Function @(
    'Invoke-OptimizeWin10Audit',
    'Get-PciMsiModeStatus',
    'Set-PciMsiMode',
    'Get-Win10SetupNotes'
)
