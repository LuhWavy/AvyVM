<#
.SYNOPSIS
    Exports a complete, self-contained AvyVM portable bundle to a USB SSD / external drive / folder.
.DESCRIPTION
    Copies both git-tracked files AND the large gitignored runtime assets (custom QEMU 11.1.3,
    patched OVMF, Windows 10 QCOW2 base + session overlay + UEFI vars, SSH keys, and Rust release
    binaries) to Destination so you can move AvyVM to your desktop PC or smaller laptop and run
    Setup-AvyVM.ps1 once.
.EXAMPLE
    .\Export-Portable-Bundle.ps1 -Destination "E:\AvyVM-Portable"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Destination
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

if (Get-Process qemu-system-x86_64 -ErrorAction SilentlyContinue) {
    Write-Error "AvyVM (qemu-system-x86_64.exe) is currently running! Shut down the VM first so the QCOW2 disk is consistent."
    exit 1
}

# Ensure QCOW2 backing path is relative before exporting
$qemuImg = Join-Path $Root 'windows-host\qemu-native\runtime-11.1.3\qemu-img.exe'
$diskDir = Join-Path $Root 'windows-host\qemu\disk'
if ((Test-Path $qemuImg) -and (Test-Path "$diskDir\win10-ltsc-session.qcow2")) {
    Push-Location $diskDir
    try {
        & $qemuImg rebase -u -b win10-ltsc-copy.qcow2 -F qcow2 win10-ltsc-session.qcow2 | Out-Null
    } finally { Pop-Location }
}

New-Item -ItemType Directory -Force -Path $Destination | Out-Null
Write-Host "Exporting complete portable AvyVM bundle -> $Destination" -ForegroundColor Cyan

# Copy repo + runtime + disks + keys + release binaries (exclude heavy build caches & .git bloat)
$xd = @(
    (Join-Path $Root '.git'),
    (Join-Path $Root 'rust-host\target\debug'),
    (Join-Path $Root 'rust-host\target\release\deps'),
    (Join-Path $Root 'rust-host\target\release\build'),
    (Join-Path $Root 'rust-host\target\release\incremental'),
    (Join-Path $Root 'rust-host\target\release\.fingerprint'),
    (Join-Path $Root 'control-center\app-profile'),
    (Join-Path $Root 'control-center\.tmp'),
    (Join-Path $Root 'windows-host\qemu\downloads'),
    (Join-Path $Root 'windows-host\qemu\debug-downloads'),
    (Join-Path $Root 'windows-host\qemu\runtime'),
    (Join-Path $Root 'windows-host\qemu\runtime-stable')
)
$roboArgs = @($Root, $Destination, '/E', '/MT:8', '/R:2', '/W:2', '/NFL', '/NDL', '/NJH', '/XD') + $xd
& robocopy @roboArgs
if ($LASTEXITCODE -ge 8) {
    Write-Error "robocopy failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

Write-Host ""
Write-Host "[OK] Portable AvyVM bundle exported to: $Destination" -ForegroundColor Green
Write-Host "     On your other PC or laptop, copy this folder anywhere and run:" -ForegroundColor White
Write-Host "       powershell -ExecutionPolicy Bypass -File .\Setup-AvyVM.ps1" -ForegroundColor Cyan
