#Requires -Version 5.1
<#
.SYNOPSIS
    Automated End-to-End Provisioner for Win10-LTSC-Stealth on Oracle VirtualBox 7.2.4.

.DESCRIPTION
    Creates and boots a Windows 10 IoT Enterprise LTSC 2021 UEFI VM (`Win10-LTSC-Stealth`)
    with unattended installation (`oem-autounattend.iso`), offline OpenSSH Server setup,
    guest hardening (`Harden-GuestVM.ps1`), NAT port forwarding (SSH 2222, dbgsrv 5005,
    KDNET 50000), and post-install VirtualBox Tier-2 host hardening (`Harden-VirtualBoxVM.ps1`).

.PARAMETER VmName
    VirtualBox VM name. Default: Win10-LTSC-Stealth.

.PARAMETER Win10IsoPath
    Path to the Windows 10 IoT Enterprise LTSC 2021 x64 ISO.

.PARAMETER VmBaseDir
    Directory where the VM folder and VDI disk will be stored. Default: C:\VMs.

.PARAMETER MemoryMB
    Guest RAM in MB. Default: 6144 (safe on 16 GB hosts; passes >= 4 GB anti-sandbox checks).

.PARAMETER Cpus
    Number of vCPUs. Default: 4.

.PARAMETER DiskSizeMB
    Dynamic VDI size in MB. Default: 102400 (100 GB).

.PARAMETER StartType
    VirtualBox startvm type: headless (default), separate, or gui.

.PARAMETER SkipStart
    Create and configure the VM without starting it.

.PARAMETER Recreate
    If the VM already exists, power it off and delete it before recreating.
#>

[CmdletBinding()]
param(
    [string]$VmName = 'Win10-LTSC-Stealth',
    [string]$Win10IsoPath = 'C:\Users\malek\Downloads\en-us_windows_10_iot_enterprise_ltsc_2021_x64_dvd_257ad90f.iso',
    [string]$VmBaseDir = 'C:\VMs',
    [int]$MemoryMB = 6144,
    [int]$Cpus = 4,
    [int]$DiskSizeMB = 102400,
    [ValidateSet('headless', 'separate', 'gui')]
    [string]$StartType = 'headless',
    [ValidateSet('piix3', 'ich9')]
    [string]$Chipset = 'piix3',
    [string]$PasswordFile = '',
    [switch]$SkipStart,
    [switch]$Recreate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$projectRoot = Split-Path -Parent (Split-Path -Parent $scriptDir)

function Find-VBoxManage {
    $candidates = @(
        "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe",
        "${env:ProgramFiles(x86)}\Oracle\VirtualBox\VBoxManage.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) { return $c }
    }
    $cmd = Get-Command 'VBoxManage.exe' -ErrorAction SilentlyContinue
    if ($null -ne $cmd) { return $cmd.Source }
    throw 'VBoxManage.exe not found. Install Oracle VirtualBox 7.x.'
}

function Invoke-VBox {
    param([Parameter(Mandatory = $true)][string[]]$ArgsList)
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $script:VBoxManage @ArgsList 2>&1 | Out-String
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    if ($code -ne 0) {
        throw "VBoxManage failed (exit $code): $($ArgsList -join ' ')`n$out"
    }
    return $out.Trim()
}

$script:VBoxManage = Find-VBoxManage
Write-Host "[INFO] VBoxManage : $script:VBoxManage" -ForegroundColor Cyan
Write-Host ("[INFO] Version    : " + (Invoke-VBox @('--version'))) -ForegroundColor Cyan

# Validate Windows 10 ISO
if (-not (Test-Path -LiteralPath $Win10IsoPath)) {
    throw "Windows 10 ISO not found: $Win10IsoPath"
}

# Check live host RAM and warn/cap if tight
$os = Get-CimInstance Win32_OperatingSystem
$freeRamMB = [math]::Round($os.FreePhysicalMemory / 1024)
Write-Host "[INFO] Host Free RAM: ${freeRamMB} MB | Requested VM RAM: ${MemoryMB} MB" -ForegroundColor Cyan
if ($MemoryMB -gt ($freeRamMB - 1536) -and $freeRamMB -gt 5632) {
    $MemoryMB = [math]::Max(4096, [math]::Floor(($freeRamMB - 1536) / 512) * 512)
    Write-Warning "Adjusted VM RAM to ${MemoryMB} MB to leave headroom for Windows host."
}

# 1. Ensure SSH keypair exists
$keyDir = Join-Path $projectRoot 'ai-control\keys'
$privKey = Join-Path $keyDir 'vm_ed25519'
$pubKey = "$privKey.pub"
if (-not (Test-Path -LiteralPath $privKey)) {
    New-Item -ItemType Directory -Path $keyDir -Force | Out-Null
    & ssh-keygen.exe -t ed25519 -N '""' -f $privKey -C 'antigravity-stealth-vm' | Out-Null
    Write-Host "[ OK ] Generated SSH keypair: $privKey" -ForegroundColor Green
}

# 2. Export host DMI profile if missing
$dmiProfile = Join-Path $scriptDir 'host-dmi-profile.json'
if (-not (Test-Path -LiteralPath $dmiProfile)) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $scriptDir 'Export-HostDMI.ps1') -OutputPath $dmiProfile -Force
}

# 3. Build oem-autounattend.iso (never uses a hardcoded plaintext password)
$oemIso = Join-Path $scriptDir 'oem-autounattend.iso'
$localPassFile = if (-not [string]::IsNullOrWhiteSpace($PasswordFile)) { $PasswordFile } else { Join-Path $keyDir 'guest_password.local.txt' }
Write-Host "[INFO] Building unattended payload ISO: $oemIso" -ForegroundColor Cyan
if (Test-Path -LiteralPath $localPassFile) {
    & python (Join-Path $scriptDir 'build_autounattend_iso.py') --output $oemIso --password-file $localPassFile
}
else {
    & python (Join-Path $scriptDir 'build_autounattend_iso.py') --output $oemIso --generate-password --password-out $localPassFile
}
if ($LASTEXITCODE -ne 0) {
    throw "build_autounattend_iso.py failed with exit code $LASTEXITCODE"
}

# 4. Handle existing VM
$existingVms = Invoke-VBox @('list', 'vms')
if ($existingVms -match ('"' + [regex]::Escape($VmName) + '"')) {
    if ($Recreate) {
        Write-Warning "VM '$VmName' already exists; removing due to -Recreate..."
        try { & $script:VBoxManage controlvm $VmName poweroff 2>&1 | Out-Null } catch {}
        Start-Sleep -Seconds 2
        Invoke-VBox @('unregistervm', $VmName, '--delete') | Out-Null
        $oldFolder = Join-Path $VmBaseDir $VmName
        $oldVdi = Join-Path $oldFolder "$VmName.vdi"
        if (Test-Path -LiteralPath $oldVdi) {
            try { Invoke-VBox @('closemedium', 'disk', $oldVdi, '--delete') | Out-Null } catch {}
        }
        if (Test-Path -LiteralPath $oldFolder) {
            Remove-Item -LiteralPath $oldFolder -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    else {
        throw "VM '$VmName' already exists. Pass -Recreate to delete and rebuild it."
    }
}

# 5. Create VM and 100 GB dynamic VDI
New-Item -ItemType Directory -Path $VmBaseDir -Force | Out-Null
$vmFolder = Join-Path $VmBaseDir $VmName
$vdiPath = Join-Path $vmFolder "$VmName.vdi"

Write-Host "[INFO] Creating VirtualBox VM '$VmName' in $VmBaseDir..." -ForegroundColor Cyan
Invoke-VBox @('createvm', '--name', $VmName, '--ostype', 'Windows10_64', '--basefolder', $VmBaseDir, '--register') | Out-Null

# Hardware configuration
Invoke-VBox @(
    'modifyvm', $VmName,
    '--memory', "$MemoryMB",
    '--cpus', "$Cpus",
    '--firmware', 'efi',
    '--chipset', $Chipset,
    '--ioapic', 'on',
    '--apic', 'on',
    '--rtcuseutc', 'off',
    '--graphicscontroller', 'vboxsvga',
    '--vram', '128',
    '--accelerate-3d', 'off',
    '--audio-enabled', 'on',
    '--audio-controller', 'hda',
    '--usb-xhci', 'on',
    '--mouse', 'ps2',
    '--keyboard', 'ps2',
    '--boot1', 'disk',
    '--boot2', 'dvd',
    '--boot3', 'none',
    '--boot4', 'none',
    '--nic1', 'nat',
    '--nic-type1', '82540EM',
    '--nat-pf1', 'ssh,tcp,127.0.0.1,2222,,22',
    '--nat-pf1', 'dbgsrv,tcp,127.0.0.1,5005,,5005',
    '--nat-pf1', 'kdnet,udp,127.0.0.1,50000,,50000'
) | Out-Null

# Storage: AHCI SATA controller + 100 GB VDI + Win10 ISO + Unattended Payload ISO
Write-Host "[INFO] Creating ${DiskSizeMB} MB dynamic VDI: $vdiPath" -ForegroundColor Cyan
Invoke-VBox @('createmedium', 'disk', '--filename', $vdiPath, '--size', "$DiskSizeMB", '--format', 'VDI', '--variant', 'Standard') | Out-Null

Invoke-VBox @('storagectl', $VmName, '--name', 'SATA', '--add', 'sata', '--controller', 'IntelAhci', '--portcount', '4', '--hostiocache', 'on', '--bootable', 'on') | Out-Null
Invoke-VBox @('storageattach', $VmName, '--storagectl', 'SATA', '--port', '0', '--device', '0', '--type', 'hdd', '--medium', $vdiPath, '--nonrotational', 'on', '--discard', 'off') | Out-Null
Invoke-VBox @('storageattach', $VmName, '--storagectl', 'SATA', '--port', '1', '--device', '0', '--type', 'dvddrive', '--medium', $Win10IsoPath) | Out-Null
Invoke-VBox @('storageattach', $VmName, '--storagectl', 'SATA', '--port', '2', '--device', '0', '--type', 'dvddrive', '--medium', $oemIso) | Out-Null

Write-Host "[ OK ] VM '$VmName' created and configured." -ForegroundColor Green

if ($SkipStart) {
    Write-Host "[INFO] -SkipStart specified; not booting VM." -ForegroundColor Yellow
    exit 0
}

# 6. Boot VM and send Enter scancodes to clear UEFI "Press any key to boot from CD or DVD..."
Write-Host "[INFO] Starting '$VmName' (--type $StartType)..." -ForegroundColor Cyan
Invoke-VBox @('startvm', $VmName, '--type', $StartType) | Out-Null

Write-Host "[INFO] Sending boot keypresses for UEFI DVD prompt..." -ForegroundColor Cyan
foreach ($delay in @(2, 2, 2, 2, 2)) {
    Start-Sleep -Seconds $delay
    try {
        & $script:VBoxManage controlvm $VmName keyboardputscancode 1c 9c 2>&1 | Out-Null
    } catch {}
}

Write-Host "[ OK ] VM '$VmName' is running unattended Windows 10 IoT Enterprise LTSC 2021 installation." -ForegroundColor Green
Write-Host "       Monitor via screenshot: VBoxManage controlvm $VmName screenshotpng screen.png" -ForegroundColor Gray
Write-Host "       Connect via SSH once ready: ssh -i `"$privKey`" -p 2222 Alex@127.0.0.1" -ForegroundColor Gray
exit 0
