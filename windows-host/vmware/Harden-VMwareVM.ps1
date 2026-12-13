<#
.SYNOPSIS
    Tier-2 VMware Workstation 17.x Pro `.vmx` hardener and auditor for Windows PowerShell 5.1.

.DESCRIPTION
    Safely backs up and hardens a VMware Workstation `.vmx` configuration file with verified
    Workstation 17.x stealth directives:
      - CPUID hypervisor bit suppression (`hypervisor.cpuid.v0 = "FALSE"`, `mce.enable = "TRUE"`,
        `vmGenCounter.enable = "FALSE"`)
      - Host SMBIOS / board / model / serial reflection + `SMBIOS.noOEMStrings = "TRUE"`
      - VMware backdoor I/O port restriction (`monitor_control.restrict_backdoor = "TRUE"`)
        and complete `isolation.tools.*` disable block
      - VMCI removal (`vmci0.present = "FALSE"`)
      - Intel `e1000e` NIC + `ethernet0.checkMACAddress = "FALSE"` + authentic consumer OUI static MAC
        (strips conflicting `ethernet0.generatedAddress*` keys)
      - SCSI/SATA disk inquiry spoofing (`scsi0:0.vendorID`, `productID`, `serialNumber`,
        `virtualSSD`, `disk.enableUUID = "FALSE"`) with active warnings if `nvme0` or `pvscsi` is present
      - Optional per-VM patched ROM binding (`efi20-64.filename`, `efi64.filename`, or `bios440.filename`)

    HONEST ARCHITECTURAL LIMITS (TIER-2):
      Even with a hardened `.vmx`, patched `EFI20-64.ROM`, no VMware Tools, and host VBS off,
      VMware Workstation on Windows CANNOT hide PCI VEN_15AD&DEV_0405 (SVGA II), PCI bridges
      15AD:0790/07A0, or unpatched RDTSC/CPUID VM-exit timing (~800-2,500+ cycles).

.PARAMETER VmxPath
    Path to the target `.vmx` file.

.PARAMETER MacAddress
    Static MAC address (`XX:XX:XX:XX:XX:XX` or 12 hex digits) using a real consumer OUI.
    Known virtual OUIs (VMware, VirtualBox, QEMU, Hyper-V, Xen, Parallels) are rejected.
    If omitted, generates a valid unicast MAC using -OuiPrefix (default `7C:D3:0A`).

.PARAMETER OuiPrefix
    3-byte authentic OUI prefix used when auto-generating a static MAC (default `7C:D3:0A`).

.PARAMETER DiskDevice
    Target SCSI/SATA disk prefix in the `.vmx` for vendor/product/serial spoofing (default `scsi0:0`).

.PARAMETER DiskVendor
    Spoofed disk vendor string (max 8 chars for SCSI INQUIRY; default `Samsung`).

.PARAMETER DiskProduct
    Spoofed disk product string (max 16 chars for SCSI INQUIRY; default `SSD 870 EVO 1TB`).

.PARAMETER DiskSerial
    Spoofed disk serial number (default `S5XNNS0R812345A`).

.PARAMETER PatchedRomPath
    Optional path or filename of a patched VMware firmware ROM (e.g., `EFI20-64.PATCHED.ROM`).

.PARAMETER RomType
    VMX directive to bind -PatchedRomPath to: `efi20-64` (default), `efi64`, or `bios440`.

.PARAMETER AuditOnly
    Read-only audit of the specified `.vmx` file against all Tier-2 stealth checks.

.PARAMETER Force
    Proceed even if a `.lck` lock directory is present next to the `.vmx` file.

.EXAMPLE
    .\Harden-VMwareVM.ps1 -VmxPath "D:\VMs\Win11\Win11.vmx" -AuditOnly
    Audits an existing `.vmx` file without modifying anything.

.EXAMPLE
    .\Harden-VMwareVM.ps1 -VmxPath "D:\VMs\Win11\Win11.vmx" -WhatIf
    Previews the backup and all `.vmx` changes without writing to disk.

.EXAMPLE
    .\Harden-VMwareVM.ps1 -VmxPath "D:\VMs\Win11\Win11.vmx" -PatchedRomPath "EFI20-64.PATCHED.ROM"
    Backs up `Win11.vmx`, strips conflicting keys, and injects verified Workstation 17.x stealth directives.

.NOTES
    Compatibility : Windows PowerShell 5.1 (Desktop) & VMware Workstation 17.x Pro.
    Author        : Tier-2 Windows-Host Hypervisor Stealth Engineering
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$VmxPath,

    [string]$MacAddress = '',

    [string]$OuiPrefix = '7C:D3:0A',

    [ValidatePattern('^(scsi|sata)\d+:\d+$')]
    [string]$DiskDevice = 'scsi0:0',

    [string]$DiskVendor = 'Samsung',

    [string]$DiskProduct = 'SSD 870 EVO 1TB',

    [string]$DiskSerial = 'S5XNNS0R812345A',

    [string]$PatchedRomPath = '',

    [ValidateSet('efi20-64', 'efi64', 'bios440')]
    [string]$RomType = 'efi20-64',

    [switch]$AuditOnly,

    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ==============================================================================
# Constants & Helper Functions (100% Windows PowerShell 5.1 Compatible)
# ==============================================================================

$script:ForbiddenOuis = @(
    '000569', # VMware
    '000C29', # VMware
    '001C14', # VMware
    '005056', # VMware
    '080027', # VirtualBox
    '0A0027', # VirtualBox
    '525400', # QEMU / KVM
    '00155D', # Hyper-V
    '001C42', # Parallels
    '00163E'  # Xen
)

$script:ConflictingKeysToRemove = @(
    'ethernet0.generatedAddress',
    'ethernet0.generatedAddressOffset',
    'vmci0.id',
    'monitor_control.disable_directexec',
    'monitor_control.vt32'
)

function Resolve-FormattedMac {
    param(
        [string]$ExplicitMac,
        [string]$DefaultOui
    )
    $hex = ''
    if (-not [string]::IsNullOrWhiteSpace($ExplicitMac)) {
        $hex = ($ExplicitMac -replace '[^0-9a-fA-F]', '').ToUpperInvariant()
        if ($hex.Length -ne 12) {
            throw "Invalid -MacAddress '$ExplicitMac': must contain 12 hex digits."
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
        throw "Rejected MAC '$hex': OUI '$ouiCheck' belongs to a known hypervisor blacklist!"
    }
    $firstByte = [Convert]::ToInt32($hex.Substring(0, 2), 16)
    if (($firstByte -band 0x01) -ne 0) {
        throw "Rejected MAC '$hex': first octet must be even (unicast bit 0 = 0)."
    }

    return ('{0}:{1}:{2}:{3}:{4}:{5}' -f `
        $hex.Substring(0,2), $hex.Substring(2,2), $hex.Substring(4,2), `
        $hex.Substring(6,2), $hex.Substring(8,2), $hex.Substring(10,2))
}

function Parse-VmxKeyValues {
    param([string[]]$Lines)
    $map = @{}
    foreach ($line in $Lines) {
        $m = [regex]::Match($line, '^\s*([^#\s=][^=]*?)\s*=\s*"([^"]*)"')
        if ($m.Success) {
            $k = $m.Groups[1].Value.Trim()
            $v = $m.Groups[2].Value
            $map[$k.ToLowerInvariant()] = [PSCustomObject]@{ Key = $k; Value = $v }
        }
    }
    return $map
}

function Show-VMwareCapabilityBanner {
    Write-Host ''
    Write-Host ('=' * 78) -ForegroundColor Yellow
    Write-Host '  TIER-2 VMWARE WORKSTATION 17.x STEALTH — ARCHITECTURAL CAPABILITY NOTICE' -ForegroundColor Yellow
    Write-Host ('=' * 78) -ForegroundColor Yellow
    Write-Host '  Defeated by this hardener (+ patched EFI20-64.ROM + no VMware Tools):' -ForegroundColor White
    Write-Host '    [+] CPUID leaf 0x1 ECX[31] & leaf 0x40000000 ("VMwareVMware")'
    Write-Host '    [+] SMBIOS Type 0/1/2/3 host reflection + Type 11 OEM string removal'
    Write-Host '    [+] Backdoor I/O port 0x5658/0x5659 & VMware Tools RPC isolation'
    Write-Host '    [+] VMCI (15AD:0740) removed; Intel e1000e NIC + authentic consumer OUI MAC'
    Write-Host '    [+] SCSI disk Vendor/Product/Serial spoofing & disk UUID suppression'
    Write-Host ''
    Write-Host '  Hard Architectural Limits on Windows Host (NOT defeated vs VMP 3.8+/3.9+):' -ForegroundColor Red
    Write-Host '    [-] Unremovable PCI VEN_15AD&DEV_0405 (SVGA II) & bridges (15AD:0790/07A0).'
    Write-Host '    [-] Unpatched RDTSC/CPUID VM-exit latency (~800-2,500+ cycles natively;'
    Write-Host '        5,000-25,000+ cycles if Windows host VBS/UMM is still enabled).'
    Write-Host '    [-] NEVER install VMware Tools or use Easy Install in a stealth guest.'
    Write-Host ('=' * 78) -ForegroundColor Yellow
    Write-Host ''
}

function Build-DesiredDirectives {
    param(
        [string]$ResolvedMac,
        [string]$DiskDev,
        [string]$Vendor,
        [string]$Product,
        [string]$Serial,
        [string]$RomPath,
        [string]$RomKind
    )
    $d = [ordered]@{
        # CPUID & Hypervisor suppression
        'hypervisor.cpuid.v0'                             = 'FALSE'
        'mce.enable'                                      = 'TRUE'
        'vmGenCounter.enable'                             = 'FALSE'

        # SMBIOS / DMI host reflection & OEM string stripping
        'smbios.reflectHost'                              = 'TRUE'
        'SMBIOS.noOEMStrings'                             = 'TRUE'
        'board-id.reflectHost'                            = 'TRUE'
        'hw.model.reflectHost'                            = 'TRUE'
        'serialNumber.reflectHost'                        = 'TRUE'

        # Backdoor I/O port & isolation hardening
        'monitor_control.restrict_backdoor'               = 'TRUE'
        'isolation.tools.getPtrLocation.disable'          = 'TRUE'
        'isolation.tools.setPtrLocation.disable'          = 'TRUE'
        'isolation.tools.setVersion.disable'              = 'TRUE'
        'isolation.tools.getVersion.disable'              = 'TRUE'
        'isolation.tools.copy.disable'                    = 'TRUE'
        'isolation.tools.paste.disable'                   = 'TRUE'
        'isolation.tools.dnd.disable'                     = 'TRUE'
        'isolation.tools.hgfs.disable'                    = 'TRUE'
        'isolation.tools.hgfsServerSet.disable'           = 'TRUE'
        'isolation.tools.vixMessage.disable'              = 'TRUE'
        'isolation.tools.setGUIOptions.enable'            = 'FALSE'
        'isolation.tools.ghi.autologon.disable'           = 'TRUE'
        'isolation.tools.ghi.launchmenu.change'           = 'TRUE'
        'isolation.tools.ghi.protocolhandler.info.disable'= 'TRUE'
        'isolation.tools.ghi.trayicon.disable'            = 'TRUE'
        'isolation.tools.dispTopoChange.disable'          = 'TRUE'
        'isolation.tools.trashFolderState.disable'        = 'TRUE'
        'isolation.tools.unity.disable'                   = 'TRUE'
        'isolation.tools.unity.push.update.disable'       = 'TRUE'
        'isolation.tools.unity.taskbar.disable'           = 'TRUE'
        'isolation.tools.unity.windowContents.disable'    = 'TRUE'
        'isolation.tools.unityActive.disable'             = 'TRUE'
        'isolation.tools.unityInterlockOperation.disable' = 'TRUE'
        'isolation.tools.memSchedFakeSampleStats.disable' = 'TRUE'
        'isolation.bios.bbs.disable'                      = 'TRUE'

        # Eliminate VMCI (PCI 15AD:0740)
        'vmci0.present'                                   = 'FALSE'

        # Intel e1000e NIC + static authentic OUI MAC
        'ethernet0.present'                               = 'TRUE'
        'ethernet0.virtualDev'                            = 'e1000e'
        'ethernet0.addressType'                           = 'static'
        'ethernet0.checkMACAddress'                       = 'FALSE'
        'ethernet0.address'                               = $ResolvedMac

        # Disk inquiry spoofing + UUID suppression
        ("$DiskDev.vendorID")                             = $Vendor
        ("$DiskDev.productID")                            = $Product
        ("$DiskDev.serialNumber")                         = $Serial
        ("$DiskDev.virtualSSD")                           = 'TRUE'
        'disk.enableUUID'                                 = 'FALSE'
    }

    if (-not [string]::IsNullOrWhiteSpace($RomPath)) {
        switch ($RomKind) {
            'efi20-64' { $d['efi20-64.filename'] = $RomPath }
            'efi64'    { $d['efi64.filename']    = $RomPath }
            'bios440'  { $d['bios440.filename']  = $RomPath }
        }
    }

    return $d
}

function Invoke-VmxAudit {
    param(
        [hashtable]$ExistingMap,
        [System.Collections.Specialized.OrderedDictionary]$Desired
    )
    Write-Host '--- .vmx Stealth Audit ---' -ForegroundColor Cyan
    $issues = 0

    # Check dangerous virtual devices
    if ($ExistingMap.ContainsKey('nvme0.present') -and ($ExistingMap['nvme0.present'].Value -ieq 'TRUE')) {
        Write-Host '[CRIT] nvme0.present = "TRUE" detected! VMware NVMe hardcodes PCI 15AD:07F0 and ignores productID/serialNumber. Migrate disk to LSI Logic SAS (lsisas1068) or SATA.' -ForegroundColor Red
        $issues++
    }
    if ($ExistingMap.ContainsKey('scsi0.virtualdev') -and ($ExistingMap['scsi0.virtualdev'].Value -ieq 'pvscsi')) {
        Write-Host '[CRIT] scsi0.virtualDev = "pvscsi" detected (exposes PCI 15AD:07C0). Switch to "lsisas1068".' -ForegroundColor Red
        $issues++
    }
    if ($ExistingMap.ContainsKey('ethernet0.virtualdev') -and ($ExistingMap['ethernet0.virtualdev'].Value -ieq 'vmxnet3')) {
        Write-Host '[CRIT] ethernet0.virtualDev = "vmxnet3" detected (exposes PCI 15AD:07B0). Switch to "e1000e".' -ForegroundColor Red
        $issues++
    }
    if ($ExistingMap.ContainsKey('ethernet0.generatedaddress')) {
        Write-Host "[WARN] Conflicting auto-generated MAC present: ethernet0.generatedAddress = `"$($ExistingMap['ethernet0.generatedaddress'].Value)`"" -ForegroundColor Yellow
        $issues++
    }
    if ($ExistingMap.ContainsKey('ethernet0.address')) {
        $macClean = ($ExistingMap['ethernet0.address'].Value -replace '[^0-9a-fA-F]', '').ToUpperInvariant()
        if (($macClean.Length -ge 6) -and ($script:ForbiddenOuis -contains $macClean.Substring(0, 6))) {
            Write-Host "[CRIT] ethernet0.address uses blacklisted hypervisor OUI: $($ExistingMap['ethernet0.address'].Value)" -ForegroundColor Red
            $issues++
        }
    }

    $missing = 0
    $mismatched = 0
    foreach ($k in $Desired.Keys) {
        $kl = $k.ToLowerInvariant()
        if ($kl -eq 'ethernet0.address') { continue } # checked separately above
        if (-not $ExistingMap.ContainsKey($kl)) {
            $missing++
        }
        elseif ($ExistingMap[$kl].Value -ine $Desired[$k]) {
            Write-Host ("[WARN] {0}: current=`"{1}`", expected=`"{2}`"" -f $k, $ExistingMap[$kl].Value, $Desired[$k]) -ForegroundColor Yellow
            $mismatched++
        }
    }

    if ($missing -gt 0) {
        Write-Host ("[WARN] {0} recommended stealth directives are missing from this .vmx." -f $missing) -ForegroundColor Yellow
    }
    $totalFindings = $issues + $missing + $mismatched
    if ($totalFindings -eq 0) {
        Write-Host '[ OK ] All checked Tier-2 VMware Workstation 17.x stealth directives are present and valid.' -ForegroundColor Green
    }
    else {
        Write-Host ("[INFO] Audit found {0} total item(s) to remediate." -f $totalFindings) -ForegroundColor Cyan
    }
    return $totalFindings
}

# ==============================================================================
# Main Execution
# ==============================================================================

Show-VMwareCapabilityBanner

# Pre-import CimCmdlets cleanly so -WhatIf doesn't emit Set Alias noise
$savedWhatIf = $WhatIfPreference
$WhatIfPreference = $false
try { Import-Module CimCmdlets -ErrorAction SilentlyContinue } finally { $WhatIfPreference = $savedWhatIf }

if (-not (Test-Path -LiteralPath $VmxPath)) {
    throw "Target .vmx file not found: '$VmxPath'"
}
$resolvedVmx = (Resolve-Path -LiteralPath $VmxPath).Path

# Warn if host VBS/Hyper-V is active (degrades VMware into UMM/WHPX mode)
try {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    if (($null -ne $cs) -and ([bool]$cs.HypervisorPresent)) {
        Write-Warning 'Windows host HypervisorPresent=True (VBS/Hyper-V active). VMware Workstation will run in degraded UMM/WHPX mode! Run ..\Disable-HostVBS.ps1 as Administrator and reboot first.'
    }
}
catch {}

# Read existing VMX lines
$rawLines = [System.IO.File]::ReadAllLines($resolvedVmx)
$existingMap = Parse-VmxKeyValues -Lines $rawLines

# Check for active VMware lock folder (.vmx.lck)
$lockDir = $resolvedVmx + '.lck'
if ((Test-Path -LiteralPath $lockDir) -and (-not $AuditOnly) -and (-not $Force)) {
    throw "VMware lock directory detected ('$lockDir'). Power off the VM completely before editing its .vmx (or pass -Force to override)."
}

# Validate MAC and build desired directive map
$resolvedMac = Resolve-FormattedMac -ExplicitMac $MacAddress -DefaultOui $OuiPrefix
$desired = Build-DesiredDirectives -ResolvedMac $resolvedMac -DiskDev $DiskDevice `
    -Vendor $DiskVendor -Product $DiskProduct -Serial $DiskSerial `
    -RomPath $PatchedRomPath -RomKind $RomType

# Always run audit first so user sees nvme0 / pvscsi / vmxnet3 warnings
$findings = Invoke-VmxAudit -ExistingMap $existingMap -Desired $desired

if ($AuditOnly) {
    Write-Host '[INFO] -AuditOnly specified: .vmx file was NOT modified.' -ForegroundColor Cyan
    exit 0
}

# Check for nvme0 / pvscsi advisory before modifying
if ($existingMap.ContainsKey('nvme0.present') -and ($existingMap['nvme0.present'].Value -ieq 'TRUE')) {
    Write-Warning "This VM currently has nvme0.present = `"TRUE`". Remember to detach the NVMe disk and attach your .vmdk to $DiskDevice (lsisas1068) so $DiskDevice.vendorID/productID/serialNumber take effect!"
}

# Build updated VMX content (preserve unrelated lines, remove conflicts, upsert desired keys)
$removeSet = @{}
foreach ($rk in $script:ConflictingKeysToRemove) {
    $removeSet[$rk.ToLowerInvariant()] = $true
}

$desiredLower = @{}
foreach ($dk in $desired.Keys) {
    $desiredLower[$dk.ToLowerInvariant()] = $dk
}

$seenKeys = @{}
$outLines = New-Object System.Collections.ArrayList

foreach ($line in $rawLines) {
    $m = [regex]::Match($line, '^\s*([^#\s=][^=]*?)\s*=')
    if ($m.Success) {
        $kLower = $m.Groups[1].Value.Trim().ToLowerInvariant()
        if ($removeSet.ContainsKey($kLower)) {
            continue
        }
        if ($desiredLower.ContainsKey($kLower)) {
            if (-not $seenKeys.ContainsKey($kLower)) {
                $canonKey = $desiredLower[$kLower]
                [void]$outLines.Add(('{0} = "{1}"' -f $canonKey, $desired[$canonKey]))
                $seenKeys[$kLower] = $true
            }
            continue
        }
    }
    [void]$outLines.Add($line)
}

$missingKeys = New-Object System.Collections.ArrayList
foreach ($dk in $desired.Keys) {
    if (-not $seenKeys.ContainsKey($dk.ToLowerInvariant())) {
        [void]$missingKeys.Add($dk)
    }
}

if ($missingKeys.Count -gt 0) {
    [void]$outLines.Add('')
    [void]$outLines.Add('# --- Tier-2 Hardened Stealth Directives (injected by Harden-VMwareVM.ps1) ---')
    foreach ($mk in $missingKeys) {
        [void]$outLines.Add(('{0} = "{1}"' -f $mk, $desired[$mk]))
    }
}

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupPath = "$resolvedVmx.bak.$timestamp"

if ($PSCmdlet.ShouldProcess($resolvedVmx, "Back up to '$backupPath' and write $($desired.Count) hardened VMware 17.x directives")) {
    Copy-Item -LiteralPath $resolvedVmx -Destination $backupPath -Force
    Write-Host "[ OK ] Created original .vmx backup: $backupPath" -ForegroundColor Green

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines($resolvedVmx, [string[]]$outLines.ToArray([string]), $utf8NoBom)
    Write-Host ("[ OK ] Hardened '{0}' ({1} directives enforced; static e1000e MAC={2})." -f $resolvedVmx, $desired.Count, $resolvedMac) -ForegroundColor Green
    if (-not [string]::IsNullOrWhiteSpace($PatchedRomPath)) {
        Write-Host ("[ OK ] Bound patched firmware ROM ({0}.filename = `"{1}`")." -f $RomType, $PatchedRomPath) -ForegroundColor Green
    }
}
else {
    Write-Host ("[INFO] -WhatIf preview complete: would back up to '{0}' and enforce {1} directives (MAC={2})." -f $backupPath, $desired.Count, $resolvedMac) -ForegroundColor Cyan
}
