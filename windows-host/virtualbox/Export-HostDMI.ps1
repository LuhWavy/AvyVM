<#
.SYNOPSIS
    Read-only extractor of the Windows host's authentic SMBIOS/DMI, ACPI OEM ID,
    processor, disk, and physical NIC OUI metadata into a clean JSON profile for
    Tier-2 VirtualBox hardening (Harden-VirtualBoxVM.ps1).

.DESCRIPTION
    Uses Win32 P/Invoke kernel32!GetSystemFirmwareTable('RSMB') and ('ACPI') combined
    with WMI/CIM queries to parse the real physical host's firmware tables without
    requiring Administrator privileges or modifying any system state.

    Extracted fields:
      - SMBIOS Type 0  : BIOS Vendor, Version, Release Date, Release/Firmware Major/Minor,
                         and Extension Byte 2 Bit 4 (DMTF Virtual Machine bit check).
      - SMBIOS Type 1  : System Vendor, Product, Version, Serial, UUID, SKU, Family.
      - SMBIOS Type 2  : BaseBoard Vendor, Product, Version, Serial, AssetTag,
                         LocationInChassis, BoardType.
      - SMBIOS Type 3  : Chassis Vendor, ChassisType (masked 0x7F), Version, Serial, AssetTag.
      - SMBIOS Type 4  : Processor Manufacturer, Version, Socket.
      - SMBIOS Type 11 : OEM Strings.
      - ACPI Headers   : Authentic 6-byte OEMID, 8-byte OEMTableID, 4-byte CreatorID
                         from FACP/DSDT/MCFG.
      - Storage & NIC  : Primary physical disk Model/Serial/Firmware and physical NIC OUI
                         for authentic AHCI and MAC cloning.

.PARAMETER OutputPath
    Destination path for the exported JSON profile. Defaults to '.\host-dmi-profile.json'.
    Existing files are NEVER overwritten unless -Force is specified.

.PARAMETER Force
    Allows overwriting an existing file at -OutputPath.

.PARAMETER PrintOnly
    Prints the extracted JSON profile to standard output without writing any file to disk.

.PARAMETER RedactSensitive
    Replaces host Serial Numbers and System UUID with format-preserving synthetic values
    (useful when sharing profiles externally while keeping realistic OEM structure).

.EXAMPLE
    .\Export-HostDMI.ps1 -PrintOnly
    Extracts and displays this host's real SMBIOS/ACPI/hardware JSON profile without writing files.

.EXAMPLE
    .\Export-HostDMI.ps1 -OutputPath .\host-dmi-profile.json
    Writes the extracted profile to host-dmi-profile.json (refuses to overwrite without -Force).

.NOTES
    Compatibility : Windows PowerShell 5.1 (Desktop), read-only (no Admin required).
    Author        : Tier-2 Windows-Host Hypervisor Stealth Engineering
#>

[CmdletBinding()]
param(
    [string]$OutputPath = '.\host-dmi-profile.json',

    [switch]$Force,

    [switch]$PrintOnly,

    [switch]$RedactSensitive
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ==============================================================================
# P/Invoke: kernel32!GetSystemFirmwareTable & EnumSystemFirmwareTables
# ==============================================================================

if (-not ('WinHostFirmware.NativeMethods' -as [type])) {
    $csharpCode = @"
using System;
using System.Runtime.InteropServices;

namespace WinHostFirmware
{
    public static class NativeMethods
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint EnumSystemFirmwareTables(
            uint FirmwareTableProviderSignature,
            byte[] pFirmwareTableEnumBuffer,
            uint BufferSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint GetSystemFirmwareTable(
            uint FirmwareTableProviderSignature,
            uint FirmwareTableID,
            byte[] pFirmwareTableBuffer,
            uint BufferSize);
    }
}
"@
    Add-Type -TypeDefinition $csharpCode -Language CSharp -ErrorAction Stop
}

function ConvertTo-FourCCBigEndian {
    param([Parameter(Mandatory = $true)][string]$Tag)
    if ($Tag.Length -ne 4) { throw "FourCC tag '$Tag' must be exactly 4 ASCII characters." }
    $b = [System.Text.Encoding]::ASCII.GetBytes($Tag)
    return [uint32](([uint32]$b[0] -shl 24) -bor ([uint32]$b[1] -shl 16) -bor ([uint32]$b[2] -shl 8) -bor [uint32]$b[3])
}

function ConvertTo-FourCCLittleEndian {
    param([Parameter(Mandatory = $true)][string]$Tag)
    if ($Tag.Length -ne 4) { throw "FourCC tag '$Tag' must be exactly 4 ASCII characters." }
    $b = [System.Text.Encoding]::ASCII.GetBytes($Tag)
    return [uint32](([uint32]$b[3] -shl 24) -bor ([uint32]$b[2] -shl 16) -bor ([uint32]$b[1] -shl 8) -bor [uint32]$b[0])
}

function Get-RawFirmwareTable {
    param(
        [Parameter(Mandatory = $true)][string]$Provider,
        [Parameter(Mandatory = $true)][uint32]$TableId
    )
    $sig = ConvertTo-FourCCBigEndian -Tag $Provider
    $size = [WinHostFirmware.NativeMethods]::GetSystemFirmwareTable($sig, $TableId, $null, 0)
    if ($size -eq 0) {
        return $null
    }
    $buf = New-Object byte[] $size
    $written = [WinHostFirmware.NativeMethods]::GetSystemFirmwareTable($sig, $TableId, $buf, $size)
    if ($written -eq 0) {
        return $null
    }
    return $buf
}

function Get-SmbiosStringByIndex {
    param(
        [string[]]$StringTable,
        [int]$Index
    )
    if (($Index -le 0) -or ($null -eq $StringTable) -or ($Index -gt $StringTable.Count)) {
        return $null
    }
    $val = $StringTable[$Index - 1]
    if ([string]::IsNullOrEmpty($val)) { return $null }
    return $val.Trim()
}

function Parse-RawSmbiosTable {
    param([byte[]]$Buffer)

    $result = @{
        SMBIOSMajor          = $null
        SMBIOSMinor          = $null
        Type0                = $null
        Type1                = $null
        Type2                = $null
        Type3                = $null
        Type4                = $null
        Type11               = @()
        StructureCount       = 0
    }

    if (($null -eq $Buffer) -or ($Buffer.Length -lt 12)) {
        return $result
    }

    $result.SMBIOSMajor = [int]$Buffer[1]
    $result.SMBIOSMinor = [int]$Buffer[2]
    $tableLen = [BitConverter]::ToUInt32($Buffer, 4)
    $startOffset = 8
    $endOffset = [Math]::Min($Buffer.Length, [int]($startOffset + $tableLen))

    $pos = $startOffset
    while (($pos + 4) -le $endOffset) {
        $structType = [int]$Buffer[$pos]
        $structLen  = [int]$Buffer[$pos + 1]
        if (($structLen -lt 4) -or (($pos + $structLen) -gt $endOffset)) {
            break
        }

        $result.StructureCount++

        # Parse null-terminated string set immediately following formatted area
        $strPos = $pos + $structLen
        $strings = New-Object System.Collections.ArrayList

        if ((($strPos + 1) -lt $endOffset) -and ($Buffer[$strPos] -eq 0) -and ($Buffer[$strPos + 1] -eq 0)) {
            # Empty string-set terminated by 0x00 0x00
            $nextPos = $strPos + 2
        }
        else {
            while ($strPos -lt $endOffset) {
                if ($Buffer[$strPos] -eq 0) {
                    $strPos++
                    break
                }
                $sStart = $strPos
                while (($strPos -lt $endOffset) -and ($Buffer[$strPos] -ne 0)) {
                    $strPos++
                }
                $sLen = $strPos - $sStart
                if ($sLen -gt 0) {
                    $sVal = [System.Text.Encoding]::ASCII.GetString($Buffer, $sStart, $sLen)
                    [void]$strings.Add($sVal)
                }
                if ($strPos -lt $endOffset) {
                    $strPos++ # consume string null terminator
                }
            }
            $nextPos = $strPos
        }

        $strArray = [string[]]$strings.ToArray([string])

        # Type 0: BIOS Information
        if (($structType -eq 0) -and ($null -eq $result.Type0)) {
            $ext2 = if ($structLen -ge 0x14) { [int]$Buffer[$pos + 0x13] } else { $null }
            $vmBit = if ($null -ne $ext2) { (($ext2 -band 0x10) -ne 0) } else { $null }
            $relMaj = if ($structLen -ge 0x16) { [int]$Buffer[$pos + 0x14] } else { $null }
            $relMin = if ($structLen -ge 0x16) { [int]$Buffer[$pos + 0x15] } else { $null }
            $fwMaj  = if ($structLen -ge 0x18) { [int]$Buffer[$pos + 0x16] } else { $null }
            $fwMin  = if ($structLen -ge 0x18) { [int]$Buffer[$pos + 0x17] } else { $null }
            # 0xFF in SMBIOS spec means "not applicable / not present"
            if ($relMaj -eq 255) { $relMaj = $null }
            if ($relMin -eq 255) { $relMin = $null }
            if ($fwMaj  -eq 255) { $fwMaj  = $null }
            if ($fwMin  -eq 255) { $fwMin  = $null }

            $result.Type0 = @{
                Vendor                  = Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x04])
                Version                 = Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x05])
                ReleaseDate             = Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x08])
                ReleaseMajor            = $relMaj
                ReleaseMinor            = $relMin
                FirmwareMajor           = $fwMaj
                FirmwareMinor           = $fwMin
                BiosCharExtByte2Hex     = if ($null -ne $ext2) { ('0x{0:X2}' -f $ext2) } else { $null }
                VirtualMachineBitSet    = $vmBit
            }
        }
        # Type 1: System Information
        elseif (($structType -eq 1) -and ($null -eq $result.Type1)) {
            $uuidStr = $null
            if ($structLen -ge 0x18) {
                $uuidBytes = New-Object byte[] 16
                [Array]::Copy($Buffer, $pos + 0x08, $uuidBytes, 0, 16)
                $uuidStr = (New-Object System.Guid (,$uuidBytes)).ToString().ToUpperInvariant()
            }
            $sku = if ($structLen -ge 0x1A) { Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x19]) } else { $null }
            $fam = if ($structLen -ge 0x1B) { Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x1A]) } else { $null }

            $result.Type1 = @{
                Vendor       = Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x04])
                Product      = Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x05])
                Version      = Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x06])
                SerialNumber = Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x07])
                UUID         = $uuidStr
                SKU          = $sku
                Family       = $fam
            }
        }
        # Type 2: BaseBoard Information
        elseif (($structType -eq 2) -and ($null -eq $result.Type2)) {
            $assetTag = if ($structLen -ge 0x09) { Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x08]) } else { $null }
            $locChass = if ($structLen -ge 0x0B) { Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x0A]) } else { $null }
            $bType    = if ($structLen -ge 0x0E) { [int]$Buffer[$pos + 0x0D] } else { 10 }

            $result.Type2 = @{
                Vendor            = Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x04])
                Product           = Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x05])
                Version           = Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x06])
                SerialNumber      = Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x07])
                AssetTag          = $assetTag
                LocationInChassis = $locChass
                BoardType         = $bType
            }
        }
        # Type 3: System Enclosure / Chassis
        elseif (($structType -eq 3) -and ($null -eq $result.Type3)) {
            $chType = if ($structLen -ge 0x06) { ([int]$Buffer[$pos + 0x05]) -band 0x7F } else { 3 }
            $chVer  = if ($structLen -ge 0x07) { Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x06]) } else { $null }
            $chSer  = if ($structLen -ge 0x08) { Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x07]) } else { $null }
            $chTag  = if ($structLen -ge 0x09) { Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x08]) } else { $null }

            $result.Type3 = @{
                Vendor       = Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x04])
                ChassisType  = $chType
                Version      = $chVer
                SerialNumber = $chSer
                AssetTag     = $chTag
            }
        }
        # Type 4: Processor Information
        elseif (($structType -eq 4) -and ($null -eq $result.Type4)) {
            $sock = if ($structLen -ge 0x05) { Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x04]) } else { $null }
            $mfg  = if ($structLen -ge 0x08) { Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x07]) } else { $null }
            $ver  = if ($structLen -ge 0x11) { Get-SmbiosStringByIndex -StringTable $strArray -Index ([int]$Buffer[$pos + 0x10]) } else { $null }

            $result.Type4 = @{
                Socket       = $sock
                Manufacturer = $mfg
                Version      = $ver
            }
        }
        # Type 11: OEM Strings
        elseif ($structType -eq 11) {
            foreach ($s in $strArray) {
                if (-not [string]::IsNullOrWhiteSpace($s)) {
                    $result.Type11 += $s.Trim()
                }
            }
        }
        # Type 127: End-of-Table
        elseif ($structType -eq 127) {
            break
        }

        if ($nextPos -le $pos) {
            break
        }
        $pos = $nextPos
    }

    return $result
}

function Get-HostAcpiOemInfo {
    $acpiInfo = [ordered]@{
        SourceTable     = $null
        OemId           = $null
        OemIdRaw6Bytes  = $null
        OemTableId      = $null
        OemTableIdRaw8B = $null
        CreatorId       = $null
    }

    foreach ($tblName in @('FACP', 'DSDT', 'MCFG', 'APIC')) {
        $tid = ConvertTo-FourCCLittleEndian -Tag $tblName
        $buf = Get-RawFirmwareTable -Provider 'ACPI' -TableId $tid
        if (($null -ne $buf) -and ($buf.Length -ge 36)) {
            $rawOem6   = [System.Text.Encoding]::ASCII.GetString($buf, 10, 6)
            $rawTbl8   = [System.Text.Encoding]::ASCII.GetString($buf, 16, 8)
            $rawCreat4 = [System.Text.Encoding]::ASCII.GetString($buf, 28, 4)
            # Clean any non-printable bytes to space
            $cleanOem6   = [regex]::Replace($rawOem6,   '[^\x20-\x7E]', ' ')
            $cleanTbl8   = [regex]::Replace($rawTbl8,   '[^\x20-\x7E]', ' ')
            $cleanCreat4 = [regex]::Replace($rawCreat4, '[^\x20-\x7E]', ' ')

            $acpiInfo.SourceTable     = $tblName
            $acpiInfo.OemId           = $cleanOem6.Trim()
            $acpiInfo.OemIdRaw6Bytes  = $cleanOem6
            $acpiInfo.OemTableId      = $cleanTbl8.Trim()
            $acpiInfo.OemTableIdRaw8B = $cleanTbl8
            $acpiInfo.CreatorId       = $cleanCreat4.Trim()
            return $acpiInfo
        }
    }

    # Fallback: Windows registry ACPI mirror
    foreach ($regSub in @('FADT', 'DSDT')) {
        $regPath = "HKLM:\HARDWARE\ACPI\$regSub"
        if (Test-Path -LiteralPath $regPath) {
            $oemKey = Get-ChildItem -LiteralPath $regPath -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -ne $oemKey) {
                $oemRaw = $oemKey.PSChildName
                $oem6 = if ($oemRaw.Length -gt 6) { $oemRaw.Substring(0, 6) } else { $oemRaw.PadRight(6, ' ') }
                $acpiInfo.SourceTable    = "Registry:$regSub"
                $acpiInfo.OemId          = $oem6.Trim()
                $acpiInfo.OemIdRaw6Bytes = $oem6
                $tblKey = Get-ChildItem -LiteralPath $oemKey.PSPath -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($null -ne $tblKey) {
                    $tRaw = $tblKey.PSChildName
                    $t8 = if ($tRaw.Length -gt 8) { $tRaw.Substring(0, 8) } else { $tRaw.PadRight(8, ' ') }
                    $acpiInfo.OemTableId      = $t8.Trim()
                    $acpiInfo.OemTableIdRaw8B = $t8
                }
                return $acpiInfo
            }
        }
    }

    return $acpiInfo
}

function Get-FirstNonEmpty {
    param([object[]]$Values)
    foreach ($v in $Values) {
        if ($null -ne $v) {
            $s = [string]$v
            if (-not [string]::IsNullOrWhiteSpace($s)) {
                return $s.Trim()
            }
        }
    }
    return ''
}

function Convert-WmiBiosDateToSmbiosDate {
    param([object]$ReleaseDate)
    if ($null -eq $ReleaseDate) { return '' }
    try {
        if ($ReleaseDate -is [datetime]) {
            return $ReleaseDate.ToString('MM/dd/yyyy')
        }
        $dt = [datetime]::Parse([string]$ReleaseDate)
        return $dt.ToString('MM/dd/yyyy')
    }
    catch {
        return ''
    }
}

function Protect-SerialValue {
    param([string]$Value, [string]$Fallback)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $Fallback }
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $Value.Length; $i++) {
        $ch = $Value[$i]
        if ($i -lt 4) {
            [void]$sb.Append($ch)
        }
        elseif ($ch -match '[0-9]') {
            [void]$sb.Append(([string](($i * 7 + 3) % 10)))
        }
        elseif ($ch -match '[A-Z]') {
            $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
            [void]$sb.Append($alphabet[($i * 5 + 2) % $alphabet.Length])
        }
        elseif ($ch -match '[a-z]') {
            $alphabet = 'abcdefghjkmnpqrstuvwxyz'
            [void]$sb.Append($alphabet[($i * 5 + 2) % $alphabet.Length])
        }
        else {
            [void]$sb.Append($ch)
        }
    }
    return $sb.ToString()
}

# ==============================================================================
# Main Extraction
# ==============================================================================

# 1. Raw SMBIOS via P/Invoke GetSystemFirmwareTable('RSMB', 0)
$rsmbRaw = Get-RawFirmwareTable -Provider 'RSMB' -TableId 0
$rsmbParsed = Parse-RawSmbiosTable -Buffer $rsmbRaw
$rsmbByteLength = if ($null -ne $rsmbRaw) { $rsmbRaw.Length } else { 0 }

# 2. Raw ACPI via P/Invoke GetSystemFirmwareTable('ACPI', ...)
$acpiInfo = Get-HostAcpiOemInfo

# 3. WMI / CIM fallback & cross-check
$cimBios    = Get-CimInstance -ClassName Win32_BIOS -ErrorAction SilentlyContinue | Select-Object -First 1
$cimCs      = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue | Select-Object -First 1
$cimCsp     = Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction SilentlyContinue | Select-Object -First 1
$cimBoard   = Get-CimInstance -ClassName Win32_BaseBoard -ErrorAction SilentlyContinue | Select-Object -First 1
$cimChassis = Get-CimInstance -ClassName Win32_SystemEnclosure -ErrorAction SilentlyContinue | Select-Object -First 1
$cimCpu     = Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
$cimDisk    = Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction SilentlyContinue |
              Where-Object { $_.InterfaceType -ne 'USB' } |
              Sort-Object -Property Index |
              Select-Object -First 1

# Physical NIC OUI extraction (exclude virtual adapters)
$physicalNics = Get-CimInstance -ClassName Win32_NetworkAdapter -ErrorAction SilentlyContinue |
                Where-Object {
                    $_.PhysicalAdapter -eq $true -and
                    -not [string]::IsNullOrWhiteSpace($_.MACAddress) -and
                    $_.Name -notmatch 'VirtualBox|VMware|Hyper-V|TAP|VPN|Bluetooth|WAN Miniport|Loopback'
                }
$primaryNic = $physicalNics | Select-Object -First 1
$hostOui = '7C:D3:0A'
$hostNicName = ''
if ($null -ne $primaryNic) {
    $macClean = ($primaryNic.MACAddress -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($macClean.Length -eq 12) {
        $hostOui = "{0}:{1}:{2}" -f $macClean.Substring(0,2), $macClean.Substring(2,2), $macClean.Substring(4,2)
    }
    $hostNicName = $primaryNic.Name
}

# Merge RSMB (primary) + CIM (fallback)
$t0 = $rsmbParsed.Type0
$t1 = $rsmbParsed.Type1
$t2 = $rsmbParsed.Type2
$t3 = $rsmbParsed.Type3
$t4 = $rsmbParsed.Type4

$biosVendor      = Get-FirstNonEmpty @($(if ($t0) { $t0.Vendor }), $(if ($cimBios) { $cimBios.Manufacturer }))
$biosVersion     = Get-FirstNonEmpty @($(if ($t0) { $t0.Version }), $(if ($cimBios) { $cimBios.SMBIOSBIOSVersion }))
$biosReleaseDate = Get-FirstNonEmpty @($(if ($t0) { $t0.ReleaseDate }), $(if ($cimBios) { Convert-WmiBiosDateToSmbiosDate $cimBios.ReleaseDate }))
$biosRelMajor    = if (($null -ne $t0) -and ($null -ne $t0.ReleaseMajor)) { [int]$t0.ReleaseMajor } elseif (($null -ne $cimBios) -and ($null -ne $cimBios.SystemBiosMajorVersion)) { [int]$cimBios.SystemBiosMajorVersion } else { 1 }
$biosRelMinor    = if (($null -ne $t0) -and ($null -ne $t0.ReleaseMinor)) { [int]$t0.ReleaseMinor } elseif (($null -ne $cimBios) -and ($null -ne $cimBios.SystemBiosMinorVersion)) { [int]$cimBios.SystemBiosMinorVersion } else { 0 }
$biosFwMajor     = if (($null -ne $t0) -and ($null -ne $t0.FirmwareMajor)) { [int]$t0.FirmwareMajor } else { $biosRelMajor }
$biosFwMinor     = if (($null -ne $t0) -and ($null -ne $t0.FirmwareMinor)) { [int]$t0.FirmwareMinor } else { $biosRelMinor }

$sysVendor       = Get-FirstNonEmpty @($(if ($t1) { $t1.Vendor }), $(if ($cimCs) { $cimCs.Manufacturer }), $(if ($cimCsp) { $cimCsp.Vendor }))
$sysProduct      = Get-FirstNonEmpty @($(if ($t1) { $t1.Product }), $(if ($cimCs) { $cimCs.Model }), $(if ($cimCsp) { $cimCsp.Name }))
$sysVersion      = Get-FirstNonEmpty @($(if ($t1) { $t1.Version }), $(if ($cimCsp) { $cimCsp.Version }))
$sysSerial       = Get-FirstNonEmpty @($(if ($t1) { $t1.SerialNumber }), $(if ($cimBios) { $cimBios.SerialNumber }))
$sysUuid         = Get-FirstNonEmpty @($(if ($t1) { $t1.UUID }), $(if ($cimCsp) { $cimCsp.UUID }))
$sysSku          = Get-FirstNonEmpty @($(if ($t1) { $t1.SKU }), $(if ($cimCs) { $cimCs.SystemSKUNumber }), $(if ($cimCsp) { $cimCsp.SKUNumber }))
$sysFamily       = Get-FirstNonEmpty @($(if ($t1) { $t1.Family }), $(if ($cimCs) { $cimCs.SystemFamily }))

$boardVendor     = Get-FirstNonEmpty @($(if ($t2) { $t2.Vendor }), $(if ($cimBoard) { $cimBoard.Manufacturer }))
$boardProduct    = Get-FirstNonEmpty @($(if ($t2) { $t2.Product }), $(if ($cimBoard) { $cimBoard.Product }))
$boardVersion    = Get-FirstNonEmpty @($(if ($t2) { $t2.Version }), $(if ($cimBoard) { $cimBoard.Version }))
$boardSerial     = Get-FirstNonEmpty @($(if ($t2) { $t2.SerialNumber }), $(if ($cimBoard) { $cimBoard.SerialNumber }))
$boardAssetTag   = Get-FirstNonEmpty @($(if ($t2) { $t2.AssetTag }), 'Base Board Asset Tag')
$boardLocation   = Get-FirstNonEmpty @($(if ($t2) { $t2.LocationInChassis }), 'Type2 - Board Chassis Location')
$boardType       = if (($null -ne $t2) -and ($null -ne $t2.BoardType)) { [int]$t2.BoardType } else { 10 }

$cimChassisType  = $null
if (($null -ne $cimChassis) -and ($null -ne $cimChassis.ChassisTypes) -and ($cimChassis.ChassisTypes.Count -gt 0)) {
    $cimChassisType = [int]$cimChassis.ChassisTypes[0]
}
$chassisVendor   = Get-FirstNonEmpty @($(if ($t3) { $t3.Vendor }), $(if ($cimChassis) { $cimChassis.Manufacturer }), $sysVendor)
$chassisType     = if (($null -ne $t3) -and ($null -ne $t3.ChassisType)) { [int]$t3.ChassisType } elseif ($null -ne $cimChassisType) { $cimChassisType } else { 3 }
$chassisVersion  = Get-FirstNonEmpty @($(if ($t3) { $t3.Version }), $(if ($cimChassis) { $cimChassis.Version }), $sysVersion)
$chassisSerial   = Get-FirstNonEmpty @($(if ($t3) { $t3.SerialNumber }), $(if ($cimChassis) { $cimChassis.SerialNumber }))
$chassisAssetTag = Get-FirstNonEmpty @($(if ($t3) { $t3.AssetTag }), $(if ($cimChassis) { $cimChassis.SMBIOSAssetTag }))

$procVendor      = Get-FirstNonEmpty @($(if ($t4) { $t4.Manufacturer }), $(if ($cimCpu) { $cimCpu.Manufacturer }), 'Intel(R) Corporation')
$procVersion     = Get-FirstNonEmpty @($(if ($t4) { $t4.Version }), $(if ($cimCpu) { $cimCpu.Name }))
$procSocket      = Get-FirstNonEmpty @($(if ($t4) { $t4.Socket }), $(if ($cimCpu) { $cimCpu.SocketDesignation }))

$diskModel       = Get-FirstNonEmpty @($(if ($cimDisk) { $cimDisk.Model }), 'KINGSTON SNV2S1000G')
$diskSerial      = Get-FirstNonEmpty @($(if ($cimDisk) { $cimDisk.SerialNumber }), '50026B768412A9E1')
$diskFirmware    = Get-FirstNonEmpty @($(if ($cimDisk) { $cimDisk.FirmwareRevision }), 'ELFK0S.6')

if ($RedactSensitive) {
    $sysSerial     = Protect-SerialValue -Value $sysSerial     -Fallback 'SYS0019410A1B234'
    $boardSerial   = Protect-SerialValue -Value $boardSerial   -Fallback 'BRD0019410987654'
    $chassisSerial = Protect-SerialValue -Value $chassisSerial -Fallback 'CHS0019410112233'
    $diskSerial    = Protect-SerialValue -Value $diskSerial    -Fallback '50026B768412A9E1'
    $sysUuid       = [Guid]::NewGuid().ToString().ToUpperInvariant()
}

# Build clean JSON profile
$profile = [ordered]@{
    SchemaVersion = '1.0'
    ExtractedAt   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    Source        = [ordered]@{
        RsmbBytes         = $rsmbByteLength
        SmbiosVersion     = if ($null -ne $rsmbParsed.SMBIOSMajor) { "$($rsmbParsed.SMBIOSMajor).$($rsmbParsed.SMBIOSMinor)" } else { 'Unknown' }
        SmbiosStructures  = $rsmbParsed.StructureCount
        Type0ExtByte2Hex  = if ($t0) { $t0.BiosCharExtByte2Hex } else { $null }
        Type0VmBitSet     = if ($t0) { $t0.VirtualMachineBitSet } else { $null }
        Redacted          = [bool]$RedactSensitive
    }
    BIOS = [ordered]@{
        Vendor        = $biosVendor
        Version       = $biosVersion
        ReleaseDate   = $biosReleaseDate
        ReleaseMajor  = $biosRelMajor
        ReleaseMinor  = $biosRelMinor
        FirmwareMajor = $biosFwMajor
        FirmwareMinor = $biosFwMinor
    }
    System = [ordered]@{
        Vendor       = $sysVendor
        Product      = $sysProduct
        Version      = $sysVersion
        SerialNumber = $sysSerial
        UUID         = $sysUuid
        SKU          = $sysSku
        Family       = $sysFamily
    }
    BaseBoard = [ordered]@{
        Vendor            = $boardVendor
        Product           = $boardProduct
        Version           = $boardVersion
        SerialNumber      = $boardSerial
        AssetTag          = $boardAssetTag
        LocationInChassis = $boardLocation
        BoardType         = $boardType
    }
    Chassis = [ordered]@{
        Vendor       = $chassisVendor
        ChassisType  = $chassisType
        Version      = $chassisVersion
        SerialNumber = $chassisSerial
        AssetTag     = $chassisAssetTag
    }
    Processor = [ordered]@{
        Manufacturer = $procVendor
        Version      = $procVersion
        Socket       = $procSocket
    }
    OEMStrings = @($rsmbParsed.Type11)
    ACPI = [ordered]@{
        SourceTable     = $acpiInfo.SourceTable
        OemId           = $acpiInfo.OemId
        OemIdRaw6Bytes  = $acpiInfo.OemIdRaw6Bytes
        OemTableId      = $acpiInfo.OemTableId
        OemTableIdRaw8B = $acpiInfo.OemTableIdRaw8B
        CreatorId       = $acpiInfo.CreatorId
    }
    Storage = [ordered]@{
        ModelNumber      = $diskModel
        SerialNumber     = $diskSerial
        FirmwareRevision = $diskFirmware
    }
    Network = [ordered]@{
        PrimaryAdapterName = $hostNicName
        AuthenticOUI       = $hostOui
    }
}

$json = $profile | ConvertTo-Json -Depth 5

if ($PrintOnly) {
    Write-Output $json
    exit 0
}

$resolvedOut = $OutputPath
if (-not [System.IO.Path]::IsPathRooted($resolvedOut)) {
    $resolvedOut = Join-Path (Get-Location).Path $resolvedOut
}

if ((Test-Path -LiteralPath $resolvedOut) -and (-not $Force)) {
    Write-Error "Output file '$resolvedOut' already exists. Pass -Force to overwrite or specify a different -OutputPath."
    exit 1
}

$parentDir = Split-Path -Parent $resolvedOut
if ($parentDir -and (-not (Test-Path -LiteralPath $parentDir))) {
    New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
}

# Write UTF-8 without BOM for clean cross-tool JSON consumption
[System.IO.File]::WriteAllText($resolvedOut, $json + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
Write-Host "[ OK ] Exported host SMBIOS/DMI & ACPI profile to: $resolvedOut" -ForegroundColor Green
Write-Host ("       BIOS: {0} {1} ({2}) | System: {3} {4} | Board: {5}/{6} | Chassis: {7} | ACPI OEM: '{8}'" -f `
    $biosVendor, $biosVersion, $biosReleaseDate, $sysVendor, $sysProduct, $boardVendor, $boardProduct, $chassisType, $acpiInfo.OemId) -ForegroundColor Cyan
