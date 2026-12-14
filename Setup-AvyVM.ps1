<#
.SYNOPSIS
    One-click portable setup for AvyVM on any Windows 10/11 PC or smaller laptop.
.DESCRIPTION
    Run once after copying/cloning AvyVM onto a new device:
      1. Verifies Windows Hypervisor Platform (WHPX), Python 3, OpenSSH, QEMU 11.1.3, and VM disks.
      2. Repairs NTFS permissions on ai-control\keys\vm_ed25519 for the current Windows user.
      3. Ensures win10-ltsc-session.qcow2 uses a relative backing path (win10-ltsc-copy.qcow2).
      4. Auto-detects this PC/laptop's RAM & CPU cores and builds matching SMBIOS tables.
      5. Installs Desktop\AvyVM.exe + clean Desktop\AvyVM\ folder (VM-Drop, VM-Downloads, Project, Scripts).
      6. Generates device-local MCP config snippet for AI clients.
#>
[CmdletBinding()]
param(
    [switch]$SkipDesktop
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host ""
Write-Host "============================================================" -ForegroundColor DarkGray
Write-Host "  AvyVM Portable Device Setup" -ForegroundColor White
Write-Host "  Root: $Root" -ForegroundColor Gray
Write-Host "============================================================" -ForegroundColor DarkGray

# 1. Detect Host Hardware
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$ramMb = [int][math]::Floor($os.TotalVisibleMemorySize / 1024)
$ramGb = [math]::Round($ramMb / 1024, 1)
$logical = [int]$cpu.NumberOfLogicalProcessors
$vendor = if ($cpu.Manufacturer) { $cpu.Manufacturer } else { 'GenuineIntel' }
Write-Host "[HOST] CPU: $($cpu.Name) ($logical threads, $vendor) | RAM: $ramGb GiB" -ForegroundColor Cyan

# Predict auto-selected stealth tier (matches launch.py)
if ($ramMb -ge 28000) { $guestRam = 12288 }
elseif ($ramMb -ge 14000) { $guestRam = 8192 }
elseif ($ramMb -ge 10000) { $guestRam = 6144 }
else { $guestRam = 4096 }

if ($logical -ge 12)     { $cores = 6; $l3 = 12288; $sku = 'i7-9750H (6C/12T)' }
elseif ($logical -ge 8)  { $cores = 4; $l3 = 8192;  $sku = 'i5-9300H (4C/8T)' }
elseif ($logical -ge 4)  { $cores = 4; $l3 = 6144;  $sku = 'i5-7300HQ (4C/4T)' }
else                     { $cores = 2; $l3 = 3072;  $sku = 'i3-7100U (2C/2T)' }
Write-Host "[TIER] Auto stealth profile -> $guestRam MiB RAM | $sku" -ForegroundColor Green

# 2. Check Prerequisites
$missing = @()
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) { $missing += "Python 3 (winget install Python.Python.3.12)" }
$ssh = Get-Command ssh -ErrorAction SilentlyContinue
if (-not $ssh) { $missing += "Windows OpenSSH Client (Settings -> Optional Features -> OpenSSH Client)" }

$whpxOk = $false
try {
    $feat = Get-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -ErrorAction Stop
    $whpxOk = ($feat.State -eq 'Enabled')
} catch {
    # Non-admin check via WinHvPlatform.dll presence + bcdedit/registry fallback
    $whpxOk = Test-Path "$env:SystemRoot\System32\WinHvPlatform.dll"
}
if ($whpxOk) {
    Write-Host "[OK]   Windows Hypervisor Platform (WHPX) detected" -ForegroundColor Green
} else {
    Write-Host "[WARN] Windows Hypervisor Platform (WHPX) may not be enabled!" -ForegroundColor Yellow
    Write-Host "       Run in Admin PowerShell, then reboot:" -ForegroundColor Yellow
    Write-Host "       Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All" -ForegroundColor White
}

$qemuExe = Join-Path $Root 'windows-host\qemu-native\runtime-11.1.3\qemu-system-x86_64.exe'
$qemuImg = Join-Path $Root 'windows-host\qemu-native\runtime-11.1.3\qemu-img.exe'
$baseImg = Join-Path $Root 'windows-host\qemu\disk\win10-ltsc-copy.qcow2'
$ovlImg  = Join-Path $Root 'windows-host\qemu\disk\win10-ltsc-session.qcow2'
$rustUi  = Join-Path $Root 'rust-host\target\release\avyvm-control-center.exe'
$rustCli = Join-Path $Root 'rust-host\target\release\avyvm.exe'

foreach ($pair in @(
    @('Custom QEMU 11.1.3 runtime', $qemuExe),
    @('Base disk win10-ltsc-copy.qcow2', $baseImg),
    @('Session overlay win10-ltsc-session.qcow2', $ovlImg),
    @('Rust Control Center binary', $rustUi),
    @('Rust CLI/MCP binary', $rustCli)
)) {
    if (Test-Path $pair[1]) {
        Write-Host "[OK]   $($pair[0])" -ForegroundColor Green
    } else {
        Write-Host "[MISS] $($pair[0]): $($pair[1])" -ForegroundColor Red
        $missing += $pair[0]
    }
}

# 3. Fix SSH private key NTFS permissions for current user (required by Windows OpenSSH on new PCs!)
$sshKey = Join-Path $Root 'ai-control\keys\vm_ed25519'
if (Test-Path $sshKey) {
    & icacls $sshKey /inheritance:r /grant:r "$($env:USERNAME):(R)" | Out-Null
    Write-Host "[OK]   SSH key ACL locked to current user ($env:USERNAME)" -ForegroundColor Green
} else {
    Write-Host "[WARN] SSH key not found at $sshKey (copy ai-control\keys\ from your main PC)" -ForegroundColor Yellow
}

# 4. Ensure QCOW2 overlay uses relative backing filename (works on any drive/folder!)
if ((Test-Path $qemuImg) -and (Test-Path $ovlImg) -and (Test-Path $baseImg)) {
    $qemuRunning = Get-Process qemu-system-x86_64 -ErrorAction SilentlyContinue
    if (-not $qemuRunning) {
        Push-Location (Split-Path $ovlImg)
        try {
            & $qemuImg rebase -u -b win10-ltsc-copy.qcow2 -F qcow2 win10-ltsc-session.qcow2 | Out-Null
            Write-Host "[OK]   QCOW2 overlay backing path verified relative (win10-ltsc-copy.qcow2)" -ForegroundColor Green
        } finally { Pop-Location }
    } else {
        Write-Host "[SKIP] QEMU is currently running; skipping QCOW2 rebase check" -ForegroundColor Yellow
    }
}

# 5. Generate SMBIOS tables matched to this device's RAM & core tier
$smbiosScript = Join-Path $Root 'windows-host\qemu\generate_stealth_smbios.py'
if ($py -and (Test-Path $smbiosScript)) {
    & python $smbiosScript --memory $guestRam --cores $cores --l3-kb $l3
}

# 6. Write device-local MCP snippet
$mcpOut = Join-Path $Root 'ai-control\mcp-config-qemu-snippet.json'
$mcpJson = @{
    mcpServers = @{
        'avyvm-control' = @{
            command = $rustCli
            args    = @('mcp', '--profile', (Join-Path $Root 'ai-control\vm_profile_qemu.json'))
        }
    }
} | ConvertTo-Json -Depth 5
Set-Content -Path $mcpOut -Value $mcpJson -Encoding UTF8
Write-Host "[OK]   Updated device MCP snippet: $mcpOut" -ForegroundColor Green

# 7. Install Clean Desktop Layout (1 executable + 1 folder)
if (-not $SkipDesktop) {
    $desk = [Environment]::GetFolderPath('Desktop')
    $avyDir = Join-Path $desk 'AvyVM'
    $scriptsDir = Join-Path $avyDir 'Scripts'
    $dropDir = Join-Path $avyDir 'VM-Drop'
    $dlDir = Join-Path $avyDir 'VM-Downloads'
    New-Item -ItemType Directory -Force -Path $avyDir, $scriptsDir, $dropDir, $dlDir | Out-Null

    # Root pointer so Desktop\AvyVM.exe always locates this exact install directory
    Set-Content -Path (Join-Path $avyDir '.avyvm-root') -Value $Root -Encoding UTF8

    # Project junction inside Desktop\AvyVM\Project
    $projLink = Join-Path $avyDir 'Project'
    if (Test-Path $projLink) { cmd /c "rmdir `"$projLink`"" 2>$null | Out-Null }
    cmd /c "mklink /J `"$projLink`" `"$Root`"" | Out-Null

    # Copy native GUI AvyVM.exe onto Desktop
    if (Test-Path $rustUi) {
        $deskExe = Join-Path $desk 'AvyVM.exe'
        try {
            Copy-Item -Path $rustUi -Destination $deskExe -Force
            Write-Host "[OK]   Installed Desktop launcher: $deskExe" -ForegroundColor Green
        } catch {
            Write-Host "[WARN] Could not overwrite Desktop\AvyVM.exe (close AvyVM Control Center first)" -ForegroundColor Yellow
        }
    }

    # Write portable helper scripts inside Desktop\AvyVM\Scripts\
    $startBat = @"
@echo off
setlocal
set "ROOT=$Root"
python "%ROOT%\windows-host\qemu\launch.py" --stealth --debug-port 5005
if errorlevel 1 pause
"@
    $stopBat = @"
@echo off
setlocal
"$rustCli" stop
"@
    $snapBat = @"
@echo off
setlocal
"$rustCli" snapshot list
pause
"@
    $sshBat = @"
@echo off
setlocal
ssh -p 2223 -i "$sshKey" Alex@127.0.0.1
"@
    Set-Content -Path (Join-Path $scriptsDir 'Start AvyVM.bat') -Value $startBat -Encoding ASCII
    Set-Content -Path (Join-Path $scriptsDir 'Stop AvyVM.bat')  -Value $stopBat  -Encoding ASCII
    Set-Content -Path (Join-Path $scriptsDir 'List Snapshots.bat') -Value $snapBat -Encoding ASCII
    Set-Content -Path (Join-Path $scriptsDir 'VM SSH Shell.bat') -Value $sshBat -Encoding ASCII
    Write-Host "[OK]   Installed clean Desktop\AvyVM\ folder (VM-Drop, VM-Downloads, Project, Scripts)" -ForegroundColor Green
}

Write-Host ""
if ($missing.Count -gt 0) {
    Write-Host "[ACTION NEEDED] Missing components:" -ForegroundColor Yellow
    $missing | ForEach-Object { Write-Host "  - $_" -ForegroundColor Yellow }
} else {
    Write-Host "[READY] AvyVM is 100% ready on this device! Double-click Desktop\AvyVM.exe to launch." -ForegroundColor Green
}
Write-Host ""
