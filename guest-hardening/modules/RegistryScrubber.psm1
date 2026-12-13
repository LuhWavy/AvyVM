#Requires -Version 5.1
<#
.SYNOPSIS
    Audits and safely scrubs VM hardware/BIOS/PnP artifacts in the Windows Registry.

.DESCRIPTION
    Distinguishes strictly between:
      1. Volatile boot-repopulated keys under HKLM\HARDWARE\* (BIOS, ACPI, DEVICEMAP\Scsi),
         which Windows regenerates from SMBIOS/ACPI/device inquiry on every reboot.
         Permanent remediation MUST be performed at the hypervisor/firmware layer.
      2. Persistent PnP & software keys under HKLM\SYSTEM\CurrentControlSet\Enum\* and HKLM\SOFTWARE\*.

    SAFETY INVARIANT:
      Under HKLM\SYSTEM\CurrentControlSet\Enum\*, this module ONLY allows modifying safe
      display strings (FriendlyName, and the display-name suffix of DeviceDesc).
      It HARD-BLOCKS any edit to boot-critical PnP properties (HardwareID, CompatibleIDs,
      Service, ClassGUID, Class, Driver, ConfigFlags, LowerFilters, UpperFilters).
#>

Set-StrictMode -Version Latest

# Hard-enforced allowlist of safe display-only PnP Enum properties
$script:SafeEnumProperties = @('FriendlyName', 'DeviceDesc')

# Banned VM / Hypervisor PCI Vendor IDs
$script:VmPciVendorMap = @{
    'VEN_1AF4' = 'Red Hat / VirtIO'
    'VEN_1B36' = 'Red Hat / QEMU PCIe'
    'VEN_1234' = 'Bochs / QEMU Standard VGA'
    'VEN_15AD' = 'VMware, Inc.'
    'VEN_80EE' = 'Oracle VirtualBox / InnoTek'
    'VEN_1414' = 'Microsoft Hyper-V'
}

# Hard VM vendor substrings (case-insensitive regex)
$script:VmArtifactPattern = '(?i)\b(QEMU|BOCHS|BXPC|VBOX|VIRTUALBOX|VMWARE|VIRTIO|RED\s*HAT|INNOTEK|PARALLELS|XENVMM|SEABIOS|OVMF|EDK\s*II|TIANOCORE|VRTUAL|MSFT\s+VIRTUAL|VIRTUAL\s+DISK|VIRTUAL\s+MACHINE|HYPER-V|QEMU0002|SANDBOXIE)\b'

function New-AuditFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Module,
        [Parameter(Mandatory = $true)][string]$Check,
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][ValidateSet('PASS', 'WARN', 'FAIL', 'INFO', 'FIXED', 'SKIPPED')][string]$Status,
        [Parameter(Mandatory = $true)][bool]$Volatile,
        [Parameter(Mandatory = $true)][string]$PersistenceLayer,
        [string]$Target = '',
        [string]$CurrentValue = '',
        [string]$Detail = '',
        [string]$Recommendation = ''
    )

    return [PSCustomObject]@{
        Module           = $Module
        Check            = $Check
        Category         = $Category
        Status           = $Status
        Volatile         = $Volatile
        PersistenceLayer = $PersistenceLayer
        Target           = $Target
        CurrentValue     = $CurrentValue
        Detail           = $Detail
        Recommendation   = $Recommendation
    }
}

function Test-SafeEnumPropertyName {
    <#
    .SYNOPSIS
        Hard safety guard preventing modification of boot-critical PnP Enum values.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PropertyName
    )

    if ($script:SafeEnumProperties -notcontains $PropertyName) {
        throw ("SAFETY BLOCK: Refusing to modify protected PnP Enum property '{0}'. Only safe display strings ({1}) may be touched." -f $PropertyName, ($script:SafeEnumProperties -join ', '))
    }
    return $true
}

function Get-SpoofHardwareProfile {
    [CmdletBinding()]
    param(
        [ValidateSet('Desktop', 'Laptop')][string]$Profile = 'Desktop'
    )

    if ($Profile -eq 'Laptop') {
        return @{
            SystemBiosVersion = @('ACRSYS - 1072009', 'InsydeH2O Version 05.32.28V1.12')
            VideoBiosVersion  = @('Intel(R) UHD Graphics GOP Driver 9.0.1086', 'NVIDIA GeForce RTX 2060 VGA BIOS')
            ScsiDiskId        = 'KINGSTON SNV2S1000G'
            NvmeDiskName      = 'KINGSTON SNV2S1000G'
            SataDiskName      = 'Samsung SSD 870 EVO 1TB'
            OpticalDriveName  = 'HL-DT-ST DVDRAM GUE1N'
            UsbMouseName      = 'HID-compliant mouse'
            UsbKeyboardName   = 'HID Keyboard Device'
            UsbTabletName     = 'HID-compliant touch pad'
            UsbGenericName    = 'USB Input Device'
            NicDisplayName    = 'Intel(R) Ethernet Connection (7) I219-V'
            GpuDisplayName    = 'NVIDIA GeForce RTX 2060'
        }
    }

    return @{
        SystemBiosVersion = @('ALASKA - 1072009', 'AMI BIOS 2401', 'American Megatrends - 5001B')
        VideoBiosVersion  = @('NVIDIA GeForce RTX 4070 VGA BIOS 95.04.3E.00')
        ScsiDiskId        = 'Samsung SSD 870 EVO 1TB'
        NvmeDiskName      = 'Samsung SSD 980 PRO 1TB'
        SataDiskName      = 'Samsung SSD 870 EVO 1TB'
        OpticalDriveName  = 'HL-DT-ST DVDRAM GH24NSC0'
        UsbMouseName      = 'HID-compliant mouse'
        UsbKeyboardName   = 'HID Keyboard Device'
        UsbTabletName     = 'USB Input Device'
        UsbGenericName    = 'USB Composite Device'
        NicDisplayName    = 'Intel(R) I211 Gigabit Network Connection'
        GpuDisplayName    = 'NVIDIA GeForce RTX 4070'
    }
}

function Get-RealisticDisplayName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$BusType,
        [Parameter(Mandatory = $true)][string]$OriginalText,
        [Parameter(Mandatory = $true)][hashtable]$HardwareProfile
    )

    $upper = $OriginalText.ToUpperInvariant()

    if ($upper -match 'DVD|CD-ROM|CDROM|OPTICAL') {
        return $HardwareProfile.OpticalDriveName
    }
    if ($upper -match 'NVME') {
        return $HardwareProfile.NvmeDiskName
    }
    if ($BusType -eq 'NVME') {
        return $HardwareProfile.NvmeDiskName
    }
    if ($BusType -in @('SCSI', 'IDE') -or $upper -match 'DISK|HARDDISK|HDD|SSD|DRIVE|STOR') {
        return $HardwareProfile.SataDiskName
    }
    if ($upper -match 'TABLET') {
        return $HardwareProfile.UsbTabletName
    }
    if ($upper -match 'MOUSE|POINTING') {
        return $HardwareProfile.UsbMouseName
    }
    if ($upper -match 'KEYBOARD|KBD') {
        return $HardwareProfile.UsbKeyboardName
    }
    if ($upper -match 'NET|ETHERNET|NIC|VIRTIO-NET|VMXNET') {
        return $HardwareProfile.NicDisplayName
    }
    if ($upper -match 'VGA|SVGA|DISPLAY|GRAPHICS|QXL|VIDEO') {
        return $HardwareProfile.GpuDisplayName
    }
    if ($BusType -eq 'USB') {
        return $HardwareProfile.UsbGenericName
    }

    return 'Standard System Device'
}

function Format-RegistryValueForDisplay {
    param($Value)
    if ($null -eq $Value) { return '<null>' }
    if ($Value -is [array]) { return ($Value -join ' | ') }
    return [string]$Value
}

function Test-ContainsVmArtifact {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    return ($Text -match $script:VmArtifactPattern)
}

function Export-RegistryKeyBackup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RegExePath,
        [Parameter(Mandatory = $true)][string]$OutputFile
    )

    try {
        $parent = Split-Path -Path $OutputFile -Parent
        if (-not (Test-Path -LiteralPath $parent)) {
            New-Item -Path $parent -ItemType Directory -Force | Out-Null
        }
        $proc = Start-Process -FilePath 'reg.exe' -ArgumentList @('export', $RegExePath, $OutputFile, '/y') -NoNewWindow -Wait -PassThru -ErrorAction Stop
        return ($proc.ExitCode -eq 0)
    }
    catch {
        return $false
    }
}

function Save-RegistryValueSnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][System.Collections.ArrayList]$BackupList,
        [Parameter(Mandatory = $true)][string]$RegistryPath,
        [Parameter(Mandatory = $true)][string]$PropertyName,
        [Parameter(Mandatory = $true)][bool]$Existed,
        $OriginalValue,
        [string]$ValueKind = 'String',
        [bool]$Volatile = $false
    )

    $serializedValue = $OriginalValue
    if ($OriginalValue -is [array]) {
        $serializedValue = @($OriginalValue | ForEach-Object { [string]$_ })
    }

    [void]$BackupList.Add([PSCustomObject]@{
        RegistryPath  = $RegistryPath
        PropertyName  = $PropertyName
        Existed       = $Existed
        OriginalValue = $serializedValue
        ValueKind     = $ValueKind
        Volatile      = $Volatile
    })
}

function Invoke-RegistryScrubAudit {
    <#
    .SYNOPSIS
        Audits and (only with -Apply) safely scrubs VM artifacts in the Windows Registry.
    #>
    [CmdletBinding()]
    param(
        [switch]$Apply,
        [ValidateSet('Desktop', 'Laptop')][string]$Profile = 'Desktop',
        [string]$BackupDir = ''
    )

    $findings = New-Object System.Collections.ArrayList
    $valueBackups = New-Object System.Collections.ArrayList
    $hwProfile = Get-SpoofHardwareProfile -Profile $Profile

    # -------------------------------------------------------------------------
    # 1. VOLATILE KEYS: HKLM\HARDWARE\DESCRIPTION\System (SystemBiosVersion, VideoBiosVersion)
    # -------------------------------------------------------------------------
    $sysDescPath = 'HKLM:\HARDWARE\DESCRIPTION\System'
    if (Test-Path -LiteralPath $sysDescPath) {
        if ($Apply -and -not [string]::IsNullOrWhiteSpace($BackupDir)) {
            [void](Export-RegistryKeyBackup -RegExePath 'HKLM\HARDWARE\DESCRIPTION\System' -OutputFile (Join-Path $BackupDir 'reg\HARDWARE_DESCRIPTION_System.reg'))
        }

        $sysProps = Get-ItemProperty -LiteralPath $sysDescPath -ErrorAction SilentlyContinue
        foreach ($propName in @('SystemBiosVersion', 'VideoBiosVersion')) {
            $rawVal = $null
            if ($null -ne $sysProps -and ($sysProps.PSObject.Properties.Name -contains $propName)) {
                $rawVal = $sysProps.$propName
            }
            $displayVal = Format-RegistryValueForDisplay -Value $rawVal

            if (Test-ContainsVmArtifact -Text $displayVal) {
                if ($Apply) {
                    Save-RegistryValueSnapshot -BackupList $valueBackups -RegistryPath $sysDescPath -PropertyName $propName -Existed $true -OriginalValue $rawVal -ValueKind 'MultiString' -Volatile $true
                    $replacement = if ($propName -eq 'SystemBiosVersion') { $hwProfile.SystemBiosVersion } else { $hwProfile.VideoBiosVersion }
                    try {
                        Set-ItemProperty -LiteralPath $sysDescPath -Name $propName -Value $replacement -Type MultiString -ErrorAction Stop
                        [void]$findings.Add((New-AuditFinding `
                            -Module 'RegistryScrubber' `
                            -Check ("Volatile BIOS Key: {0}" -f $propName) `
                            -Category 'Registry-Volatile' `
                            -Status 'FIXED' `
                            -Volatile $true `
                            -PersistenceLayer 'Volatile (repopulated on every reboot from SMBIOS/firmware)' `
                            -Target ("{0}\{1}" -f $sysDescPath, $propName) `
                            -CurrentValue ($replacement -join ' | ') `
                            -Detail ("Temporarily scrubbed in-session (was: '{0}'). WARNING: Windows resets HKLM\HARDWARE\* on reboot!" -f $displayVal) `
                            -Recommendation 'For permanent stealth, patch SMBIOS/OVMF/firmware at the hypervisor layer (kvm-qemu/ or windows-host/).'))
                    }
                    catch {
                        [void]$findings.Add((New-AuditFinding `
                            -Module 'RegistryScrubber' `
                            -Check ("Volatile BIOS Key: {0}" -f $propName) `
                            -Category 'Registry-Volatile' `
                            -Status 'FAIL' `
                            -Volatile $true `
                            -PersistenceLayer 'Volatile (repopulated on every reboot from SMBIOS/firmware)' `
                            -Target ("{0}\{1}" -f $sysDescPath, $propName) `
                            -CurrentValue $displayVal `
                            -Detail ("Failed to scrub volatile key: {0}" -f $_.Exception.Message) `
                            -Recommendation 'Run elevated as Administrator, and fix permanently at the hypervisor/firmware layer.'))
                    }
                }
                else {
                    [void]$findings.Add((New-AuditFinding `
                        -Module 'RegistryScrubber' `
                        -Check ("Volatile BIOS Key: {0}" -f $propName) `
                        -Category 'Registry-Volatile' `
                        -Status 'FAIL' `
                        -Volatile $true `
                        -PersistenceLayer 'Volatile (repopulated on every reboot from SMBIOS/firmware)' `
                        -Target ("{0}\{1}" -f $sysDescPath, $propName) `
                        -CurrentValue $displayVal `
                        -Detail 'VM/hypervisor signature found in volatile HKLM\HARDWARE\DESCRIPTION\System.' `
                        -Recommendation 'Permanent fix requires hypervisor SMBIOS/firmware patching; -Apply performs temporary in-session scrub only.'))
                }
            }
            else {
                [void]$findings.Add((New-AuditFinding `
                    -Module 'RegistryScrubber' `
                    -Check ("Volatile BIOS Key: {0}" -f $propName) `
                    -Category 'Registry-Volatile' `
                    -Status 'PASS' `
                    -Volatile $true `
                    -PersistenceLayer 'Volatile (repopulated on every reboot from SMBIOS/firmware)' `
                    -Target ("{0}\{1}" -f $sysDescPath, $propName) `
                    -CurrentValue $displayVal `
                    -Detail 'No VM signature detected.'))
            }
        }
    }

    # -------------------------------------------------------------------------
    # 2. VOLATILE KEYS: HKLM\HARDWARE\DESCRIPTION\System\BIOS (SMBIOS Mirror - Audit Only)
    # -------------------------------------------------------------------------
    $biosMirrorPath = 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS'
    if (Test-Path -LiteralPath $biosMirrorPath) {
        $biosProps = Get-ItemProperty -LiteralPath $biosMirrorPath -ErrorAction SilentlyContinue
        $biosFields = @('BIOSVendor', 'BIOSVersion', 'SystemManufacturer', 'SystemProductName', 'BaseBoardManufacturer', 'BaseBoardProduct', 'SystemFamily')
        $dirtyBios = New-Object System.Collections.ArrayList
        foreach ($field in $biosFields) {
            if ($null -ne $biosProps -and ($biosProps.PSObject.Properties.Name -contains $field)) {
                $valStr = Format-RegistryValueForDisplay -Value $biosProps.$field
                if (Test-ContainsVmArtifact -Text $valStr) {
                    [void]$dirtyBios.Add(("{0}='{1}'" -f $field, $valStr))
                }
            }
        }

        if ($dirtyBios.Count -gt 0) {
            [void]$findings.Add((New-AuditFinding `
                -Module 'RegistryScrubber' `
                -Check 'SMBIOS Registry Mirror (System\BIOS)' `
                -Category 'Registry-Volatile' `
                -Status 'FAIL' `
                -Volatile $true `
                -PersistenceLayer 'Volatile (kernel-populated from raw SMBIOS RSMB table at boot)' `
                -Target $biosMirrorPath `
                -CurrentValue ($dirtyBios -join '; ') `
                -Detail 'VM strings detected in SMBIOS registry mirror. Note: VMProtect 3.6+ reads raw RSMB via NtQuerySystemInformation(0x4C) directly, bypassing registry edits.' `
                -Recommendation 'Patch SMBIOS Types 0/1/2/3/4/11/17 at the hypervisor/OVMF layer (kvm-qemu/ or windows-host/).'))
        }
        else {
            $summaryStr = "BIOS='{0}' System='{1} {2}'" -f $biosProps.BIOSVendor, $biosProps.SystemManufacturer, $biosProps.SystemProductName
            [void]$findings.Add((New-AuditFinding `
                -Module 'RegistryScrubber' `
                -Check 'SMBIOS Registry Mirror (System\BIOS)' `
                -Category 'Registry-Volatile' `
                -Status 'PASS' `
                -Volatile $true `
                -PersistenceLayer 'Volatile (kernel-populated from raw SMBIOS RSMB table at boot)' `
                -Target $biosMirrorPath `
                -CurrentValue $summaryStr `
                -Detail 'No VM vendor strings found in HKLM\HARDWARE\DESCRIPTION\System\BIOS.'))
        }
    }

    # -------------------------------------------------------------------------
    # 3. VOLATILE KEYS: HKLM\HARDWARE\ACPI\* (ACPI OEM IDs & WAET - Audit Only)
    # -------------------------------------------------------------------------
    $acpiRoot = 'HKLM:\HARDWARE\ACPI'
    if (Test-Path -LiteralPath $acpiRoot) {
        $waetPath = Join-Path $acpiRoot 'WAET'
        if (Test-Path -LiteralPath $waetPath) {
            [void]$findings.Add((New-AuditFinding `
                -Module 'RegistryScrubber' `
                -Check 'ACPI WAET Table Presence' `
                -Category 'Registry-Volatile' `
                -Status 'FAIL' `
                -Volatile $true `
                -PersistenceLayer 'Volatile (populated by Windows HAL from firmware ACPI tables)' `
                -Target $waetPath `
                -CurrentValue 'WAET present' `
                -Detail 'Windows ACPI Emulated Devices Table (WAET) exists ONLY on virtual machines/hypervisors.' `
                -Recommendation 'Disable build_waet() in QEMU (hw/i386/acpi-build.c); cannot be permanently removed from inside Windows guest.'))
        }
        else {
            [void]$findings.Add((New-AuditFinding `
                -Module 'RegistryScrubber' `
                -Check 'ACPI WAET Table Presence' `
                -Category 'Registry-Volatile' `
                -Status 'PASS' `
                -Volatile $true `
                -PersistenceLayer 'Volatile (populated by Windows HAL from firmware ACPI tables)' `
                -Target $waetPath `
                -CurrentValue 'Not present' `
                -Detail 'No WAET emulated-devices table found in ACPI registry hive.'))
        }

        $acpiHits = New-Object System.Collections.ArrayList
        foreach ($tableName in @('DSDT', 'FADT', 'RSDT', 'FACP')) {
            $tablePath = Join-Path $acpiRoot $tableName
            if (Test-Path -LiteralPath $tablePath) {
                $subKeys = @(Get-ChildItem -LiteralPath $tablePath -Recurse -ErrorAction SilentlyContinue)
                foreach ($sk in $subKeys) {
                    if (Test-ContainsVmArtifact -Text $sk.Name) {
                        [void]$acpiHits.Add($sk.Name.Replace('HKEY_LOCAL_MACHINE\', 'HKLM\'))
                    }
                }
            }
        }

        if ($acpiHits.Count -gt 0) {
            [void]$findings.Add((New-AuditFinding `
                -Module 'RegistryScrubber' `
                -Check 'ACPI Table OEM/Table ID Subkeys' `
                -Category 'Registry-Volatile' `
                -Status 'FAIL' `
                -Volatile $true `
                -PersistenceLayer 'Volatile (populated by Windows HAL from firmware ACPI tables)' `
                -Target $acpiRoot `
                -CurrentValue (($acpiHits | Select-Object -First 5) -join '; ') `
                -Detail ("Found {0} ACPI subkey(s) containing VM OEM/Table IDs." -f $acpiHits.Count) `
                -Recommendation 'Patch 6-byte OEMID / 8-byte OEMTableID / 4-byte CreatorID in QEMU/OVMF or VirtualBox AcpiOemId.'))
        }
        else {
            [void]$findings.Add((New-AuditFinding `
                -Module 'RegistryScrubber' `
                -Check 'ACPI Table OEM/Table ID Subkeys' `
                -Category 'Registry-Volatile' `
                -Status 'PASS' `
                -Volatile $true `
                -PersistenceLayer 'Volatile (populated by Windows HAL from firmware ACPI tables)' `
                -Target $acpiRoot `
                -CurrentValue 'Clean' `
                -Detail 'No VM OEM identifiers found under HKLM\HARDWARE\ACPI\{DSDT,FADT,RSDT}.'))
        }
    }

    # -------------------------------------------------------------------------
    # 4. VOLATILE KEYS: HKLM\HARDWARE\DEVICEMAP\Scsi\...\Logical Unit Id *\Identifier
    # -------------------------------------------------------------------------
    $scsiMapRoot = 'HKLM:\HARDWARE\DEVICEMAP\Scsi'
    if (Test-Path -LiteralPath $scsiMapRoot) {
        $scsiLuns = @(Get-ChildItem -LiteralPath $scsiMapRoot -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'Logical Unit Id*' })
        $scsiDirtyCount = 0
        $scsiFixedCount = 0
        $scsiDetails = New-Object System.Collections.ArrayList

        if ($Apply -and -not [string]::IsNullOrWhiteSpace($BackupDir) -and $scsiLuns.Count -gt 0) {
            [void](Export-RegistryKeyBackup -RegExePath 'HKLM\HARDWARE\DEVICEMAP\Scsi' -OutputFile (Join-Path $BackupDir 'reg\HARDWARE_DEVICEMAP_Scsi.reg'))
        }

        foreach ($lun in $scsiLuns) {
            $lunProps = Get-ItemProperty -LiteralPath $lun.PSPath -ErrorAction SilentlyContinue
            if ($null -eq $lunProps -or -not ($lunProps.PSObject.Properties.Name -contains 'Identifier')) {
                continue
            }
            $ident = [string]$lunProps.Identifier
            if (Test-ContainsVmArtifact -Text $ident) {
                $scsiDirtyCount++
                $lunType = if ($lunProps.PSObject.Properties.Name -contains 'Type') { [string]$lunProps.Type } else { 'DiskPeripheral' }
                $cleanIdent = if ($lunType -match 'CdRom|Optical' -or $ident -match '(?i)DVD|CD-ROM|CDROM') {
                    $hwProfile.OpticalDriveName
                } else {
                    $hwProfile.ScsiDiskId
                }

                if ($Apply) {
                    Save-RegistryValueSnapshot -BackupList $valueBackups -RegistryPath $lun.PSPath -PropertyName 'Identifier' -Existed $true -OriginalValue $ident -ValueKind 'String' -Volatile $true
                    try {
                        Set-ItemProperty -LiteralPath $lun.PSPath -Name 'Identifier' -Value $cleanIdent -Type String -ErrorAction Stop
                        $scsiFixedCount++
                        [void]$scsiDetails.Add(("{0} -> {1}" -f $ident, $cleanIdent))
                    }
                    catch {
                        [void]$scsiDetails.Add(("{0} (scrub error: {1})" -f $ident, $_.Exception.Message))
                    }
                }
                else {
                    [void]$scsiDetails.Add(("{0} [{1}]" -f $ident, $lun.Name.Replace('HKEY_LOCAL_MACHINE\', 'HKLM\')))
                }
            }
        }

        if ($scsiDirtyCount -gt 0) {
            $status = if ($Apply -and $scsiFixedCount -eq $scsiDirtyCount) { 'FIXED' } else { 'FAIL' }
            $detailMsg = if ($Apply) {
                ("Temporarily scrubbed {0}/{1} volatile SCSI Identifier(s): {2}. WARNING: Resets on reboot unless virtual disk inquiry strings are fixed at hypervisor layer!" -f $scsiFixedCount, $scsiDirtyCount, ($scsiDetails -join '; '))
            } else {
                ("Found {0} VM SCSI LUN Identifier(s): {1}" -f $scsiDirtyCount, ($scsiDetails -join '; '))
            }
            [void]$findings.Add((New-AuditFinding `
                -Module 'RegistryScrubber' `
                -Check 'Volatile SCSI DeviceMap Identifiers' `
                -Category 'Registry-Volatile' `
                -Status $status `
                -Volatile $true `
                -PersistenceLayer 'Volatile (repopulated on every reboot from storage INQUIRY)' `
                -Target $scsiMapRoot `
                -CurrentValue ($scsiDetails -join '; ') `
                -Detail $detailMsg `
                -Recommendation 'For permanent stealth, spoof SATA/NVMe/SCSI model/serial at hypervisor layer or use VFIO NVMe passthrough.'))
        }
        else {
            [void]$findings.Add((New-AuditFinding `
                -Module 'RegistryScrubber' `
                -Check 'Volatile SCSI DeviceMap Identifiers' `
                -Category 'Registry-Volatile' `
                -Status 'PASS' `
                -Volatile $true `
                -PersistenceLayer 'Volatile (repopulated on every reboot from storage INQUIRY)' `
                -Target $scsiMapRoot `
                -CurrentValue ("{0} LUN(s) scanned" -f $scsiLuns.Count) `
                -Detail 'No VM storage identifiers detected in HKLM\HARDWARE\DEVICEMAP\Scsi.'))
        }
    }

    # -------------------------------------------------------------------------
    # 5. PERSISTENT KEYS: HKLM\SYSTEM\CurrentControlSet\Enum\{PCI,SCSI,IDE,NVME,USB}
    #    SAFETY: ONLY FriendlyName (and DeviceDesc display suffix) may be edited!
    #    NEVER touch HardwareID, CompatibleIDs, Service, ClassGUID!
    # -------------------------------------------------------------------------
    $enumRoot = 'HKLM:\SYSTEM\CurrentControlSet\Enum'
    $enumBuses = @('PCI', 'SCSI', 'IDE', 'NVME', 'USB')
    $pciVendorHits = New-Object System.Collections.ArrayList
    $enumStringHits = New-Object System.Collections.ArrayList
    $enumFixedCount = 0
    $enumAccessDeniedCount = 0

    foreach ($bus in $enumBuses) {
        $busPath = Join-Path $enumRoot $bus
        if (-not (Test-Path -LiteralPath $busPath)) {
            continue
        }

        $deviceKeys = @(Get-ChildItem -LiteralPath $busPath -ErrorAction SilentlyContinue)
        foreach ($devKey in $deviceKeys) {
            # Check PCI Vendor IDs directly on device key name
            if ($bus -eq 'PCI') {
                foreach ($vid in $script:VmPciVendorMap.Keys) {
                    if ($devKey.PSChildName -match ("(?i){0}" -f [regex]::Escape($vid))) {
                        [void]$pciVendorHits.Add(("{0} ({1})" -f $devKey.PSChildName, $script:VmPciVendorMap[$vid]))
                    }
                }
            }

            $instanceKeys = @(Get-ChildItem -LiteralPath $devKey.PSPath -ErrorAction SilentlyContinue)
            foreach ($instKey in $instanceKeys) {
                $instProps = Get-ItemProperty -LiteralPath $instKey.PSPath -ErrorAction SilentlyContinue
                if ($null -eq $instProps) { continue }

                $friendly = if ($instProps.PSObject.Properties.Name -contains 'FriendlyName') { [string]$instProps.FriendlyName } else { '' }
                $devDesc  = if ($instProps.PSObject.Properties.Name -contains 'DeviceDesc')   { [string]$instProps.DeviceDesc }   else { '' }

                $friendlyDirty = Test-ContainsVmArtifact -Text $friendly
                $descDisplayPart = $devDesc
                $descPrefix = ''
                if ($devDesc -match '^(@[^;]+;)(.*)$') {
                    $descPrefix = $Matches[1]
                    $descDisplayPart = $Matches[2]
                }
                $descDirty = Test-ContainsVmArtifact -Text $descDisplayPart

                if (-not $friendlyDirty -and -not $descDirty) {
                    continue
                }

                $shortPath = $instKey.Name.Replace('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\', 'Enum\')
                $sampleLabel = if (-not [string]::IsNullOrWhiteSpace($friendly)) { $friendly } else { $descDisplayPart }
                [void]$enumStringHits.Add(("{0}: '{1}'" -f $shortPath, $sampleLabel))

                if ($Apply) {
                    $newDisplay = Get-RealisticDisplayName -BusType $bus -OriginalText $sampleLabel -HardwareProfile $hwProfile

                    # Export targeted instance key before editing
                    if (-not [string]::IsNullOrWhiteSpace($BackupDir)) {
                        $safeFileName = ($shortPath -replace '[\\/:*?"<>|]', '_') + '.reg'
                        $regPathNative = $instKey.Name.Replace('HKEY_LOCAL_MACHINE\', 'HKLM\')
                        [void](Export-RegistryKeyBackup -RegExePath $regPathNative -OutputFile (Join-Path $BackupDir ("reg\enum\{0}" -f $safeFileName)))
                    }

                    # SAFETY GUARD: Strictly allow ONLY FriendlyName / DeviceDesc display text
                    if ($friendlyDirty) {
                        [void](Test-SafeEnumPropertyName -PropertyName 'FriendlyName')
                        Save-RegistryValueSnapshot -BackupList $valueBackups -RegistryPath $instKey.PSPath -PropertyName 'FriendlyName' -Existed $true -OriginalValue $friendly -ValueKind 'String' -Volatile $false
                        try {
                            Set-ItemProperty -LiteralPath $instKey.PSPath -Name 'FriendlyName' -Value $newDisplay -Type String -ErrorAction Stop
                            $enumFixedCount++
                        }
                        catch [System.UnauthorizedAccessException] {
                            $enumAccessDeniedCount++
                        }
                        catch {
                            $enumAccessDeniedCount++
                        }
                    }

                    if ($descDirty) {
                        [void](Test-SafeEnumPropertyName -PropertyName 'DeviceDesc')
                        $newDescValue = if (-not [string]::IsNullOrWhiteSpace($descPrefix)) { $descPrefix + $newDisplay } else { $newDisplay }
                        Save-RegistryValueSnapshot -BackupList $valueBackups -RegistryPath $instKey.PSPath -PropertyName 'DeviceDesc' -Existed $true -OriginalValue $devDesc -ValueKind 'String' -Volatile $false
                        try {
                            Set-ItemProperty -LiteralPath $instKey.PSPath -Name 'DeviceDesc' -Value $newDescValue -Type String -ErrorAction Stop
                            if (-not $friendlyDirty) { $enumFixedCount++ }
                        }
                        catch [System.UnauthorizedAccessException] {
                            if (-not $friendlyDirty) { $enumAccessDeniedCount++ }
                        }
                        catch {
                            if (-not $friendlyDirty) { $enumAccessDeniedCount++ }
                        }
                    }
                }
            }
        }
    }

    if ($pciVendorHits.Count -gt 0) {
        [void]$findings.Add((New-AuditFinding `
            -Module 'RegistryScrubber' `
            -Check 'PCI Bus Hardware Vendor IDs (Enum\PCI)' `
            -Category 'Registry-Persistent' `
            -Status 'FAIL' `
            -Volatile $false `
            -PersistenceLayer 'Persistent PnP HardwareID (NEVER modify in registry - hypervisor layer only!)' `
            -Target 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI' `
            -CurrentValue (($pciVendorHits | Select-Object -First 8) -join '; ') `
            -Detail ("Detected {0} virtual PCI Vendor ID device(s). HardwareID/Service/ClassGUID are intentionally NEVER modified by this script to prevent BSOD/unbootable OS." -f $pciVendorHits.Count) `
            -Recommendation 'Eliminate virtual PCI devices at the hypervisor layer (VFIO GPU/NVMe/USB passthrough + patched QEMU PCI root ports/subvendor IDs).'))
    }
    else {
        [void]$findings.Add((New-AuditFinding `
            -Module 'RegistryScrubber' `
            -Check 'PCI Bus Hardware Vendor IDs (Enum\PCI)' `
            -Category 'Registry-Persistent' `
            -Status 'PASS' `
            -Volatile $false `
            -PersistenceLayer 'Persistent PnP HardwareID' `
            -Target 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI' `
            -CurrentValue 'No banned VIDs' `
            -Detail 'Zero virtual PCI Vendor IDs (1AF4, 1B36, 1234, 15AD, 80EE, 1414) found in Enum\PCI.'))
    }

    if ($enumStringHits.Count -gt 0) {
        if ($Apply) {
            $enumStatus = if ($enumFixedCount -gt 0 -and $enumAccessDeniedCount -eq 0) { 'FIXED' } else { 'WARN' }
            $detailStr = "Scrubbed FriendlyName/DeviceDesc display strings on {0}/{1} PnP instance(s)." -f $enumFixedCount, $enumStringHits.Count
            if ($enumAccessDeniedCount -gt 0) {
                $detailStr += (" {0} key(s) are SYSTEM-ACL protected (skipped safely without forcing risky ACL takeover on boot PnP tree)." -f $enumAccessDeniedCount)
            }
            [void]$findings.Add((New-AuditFinding `
                -Module 'RegistryScrubber' `
                -Check 'PnP Enum Display Strings (PCI/SCSI/IDE/NVME/USB)' `
                -Category 'Registry-Persistent' `
                -Status $enumStatus `
                -Volatile $false `
                -PersistenceLayer 'Persistent PnP Display Metadata (FriendlyName / DeviceDesc only)' `
                -Target $enumRoot `
                -CurrentValue (($enumStringHits | Select-Object -First 6) -join '; ') `
                -Detail $detailStr `
                -Recommendation 'For SYSTEM-protected keys or historical ghost devices, clean OS installation on finalized hardened hardware is the gold standard.'))
        }
        else {
            [void]$findings.Add((New-AuditFinding `
                -Module 'RegistryScrubber' `
                -Check 'PnP Enum Display Strings (PCI/SCSI/IDE/NVME/USB)' `
                -Category 'Registry-Persistent' `
                -Status 'FAIL' `
                -Volatile $false `
                -PersistenceLayer 'Persistent PnP Display Metadata (FriendlyName / DeviceDesc only)' `
                -Target $enumRoot `
                -CurrentValue (($enumStringHits | Select-Object -First 6) -join '; ') `
                -Detail ("Found {0} PnP Enum instance(s) with VM keywords in FriendlyName/DeviceDesc." -f $enumStringHits.Count) `
                -Recommendation 'Run with -Apply to safely scrub FriendlyName/DeviceDesc display text (HardwareID/Service/ClassGUID remain untouched), and harden hardware at hypervisor layer.'))
        }
    }
    else {
        [void]$findings.Add((New-AuditFinding `
            -Module 'RegistryScrubber' `
            -Check 'PnP Enum Display Strings (PCI/SCSI/IDE/NVME/USB)' `
            -Category 'Registry-Persistent' `
            -Status 'PASS' `
            -Volatile $false `
            -PersistenceLayer 'Persistent PnP Display Metadata' `
            -Target $enumRoot `
            -CurrentValue 'Clean' `
            -Detail 'No VM display strings detected in Enum\{PCI,SCSI,IDE,NVME,USB}.'))
    }

    # -------------------------------------------------------------------------
    # 6. PERSISTENT KEYS: Known Hypervisor Guest Software Registry Keys (Audit)
    # -------------------------------------------------------------------------
    $vmSoftwareKeys = @(
        @{ Path = 'HKLM:\SOFTWARE\VMware, Inc.\VMware Tools'; Name = 'VMware Tools' },
        @{ Path = 'HKLM:\SOFTWARE\Oracle\VirtualBox Guest Additions'; Name = 'VirtualBox Guest Additions' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters'; Name = 'Hyper-V Guest Parameters' },
        @{ Path = 'HKLM:\SOFTWARE\Red Hat\Virtio-Win'; Name = 'Red Hat VirtIO-Win' },
        @{ Path = 'HKLM:\SOFTWARE\QEMU'; Name = 'QEMU Guest Software' }
    )
    $foundSwKeys = New-Object System.Collections.ArrayList
    foreach ($entry in $vmSoftwareKeys) {
        if (Test-Path -LiteralPath $entry.Path) {
            [void]$foundSwKeys.Add(("{0} ({1})" -f $entry.Name, $entry.Path))
        }
    }

    if ($foundSwKeys.Count -gt 0) {
        [void]$findings.Add((New-AuditFinding `
            -Module 'RegistryScrubber' `
            -Check 'Hypervisor Guest Software Registry Keys' `
            -Category 'Registry-Persistent' `
            -Status 'FAIL' `
            -Volatile $false `
            -PersistenceLayer 'Persistent Software Registry' `
            -Target 'HKLM:\SOFTWARE\*' `
            -CurrentValue ($foundSwKeys -join '; ') `
            -Detail ("Found {0} installed guest-integration software registry key(s)." -f $foundSwKeys.Count) `
            -Recommendation 'Uninstall VMware Tools / VBox Guest Additions / VirtIO guest packages cleanly via Apps & Features, then reboot.'))
    }
    else {
        [void]$findings.Add((New-AuditFinding `
            -Module 'RegistryScrubber' `
            -Check 'Hypervisor Guest Software Registry Keys' `
            -Category 'Registry-Persistent' `
            -Status 'PASS' `
            -Volatile $false `
            -PersistenceLayer 'Persistent Software Registry' `
            -Target 'HKLM:\SOFTWARE\*' `
            -CurrentValue 'None found' `
            -Detail 'No VMware Tools, VBox Guest Additions, Hyper-V Guest, or VirtIO software keys found.'))
    }

    # Persist surgical registry value backup snapshot when -Apply made changes
    if ($Apply -and -not [string]::IsNullOrWhiteSpace($BackupDir) -and $valueBackups.Count -gt 0) {
        $snapFile = Join-Path $BackupDir 'registry-values-backup.json'
        $valueBackups | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $snapFile -Encoding UTF8
    }

    return [PSCustomObject]@{
        Findings     = $findings.ToArray()
        ValueBackups = $valueBackups.ToArray()
    }
}

Export-ModuleMember -Function @(
    'Invoke-RegistryScrubAudit',
    'Test-SafeEnumPropertyName',
    'Get-SpoofHardwareProfile'
)
