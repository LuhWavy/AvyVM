<#
.SYNOPSIS
    Packages all gitignored custom-compiled AvyVM binaries into a single release archive
    (avyvm-runtime-win64.zip + .sha256) and optionally publishes it to GitHub Releases.
.DESCRIPTION
    Bundles:
      - Custom-patched QEMU 11.1.3 WHPX + SDL2 + slirp + patched stealth OVMF
      - Native Rust host binaries (avyvm.exe, avyvm-control-center.exe)
      - Custom ACPI table (ssdt-thermal.aml)
      - Guest binaries (deskbridge.exe, AVYHOOK plugins/scrub/run, AvyWiperShield v2.4,
        vm-audit.exe, anti-debug-audit.exe, offline OpenSSH-Win64.zip)
    Zero personal keys, zero QCOW2 disks, zero malware samples are included.
.EXAMPLE
    .\Build-RuntimeRelease.ps1 -Tag "v1.0.0-runtime" -Publish
#>
[CmdletBinding()]
param(
    [string]$Tag = "v1.0.0-runtime",
    [string]$Repo = "LuhWavy/AvyVM",
    [string]$OutDir = "",
    [switch]$Publish
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $env:TEMP "AvyVM-Release-Build"
}

$stageDir = Join-Path $OutDir "stage"
$zipPath  = Join-Path $OutDir "avyvm-runtime-win64.zip"
$shaPath  = Join-Path $OutDir "avyvm-runtime-win64.zip.sha256"

if (Test-Path $stageDir) { Remove-Item -Recurse -Force $stageDir }
if (Test-Path $zipPath)  { Remove-Item -Force $zipPath }
if (Test-Path $shaPath)  { Remove-Item -Force $shaPath }
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

# Exact relative paths to include in the runtime bundle (no keys, no disks, no malware)
$items = @(
    @{ Src = 'windows-host\qemu-native\runtime-11.1.3'; Required = $true;  IsDir = $true  },
    @{ Src = 'rust-host\target\release\avyvm.exe';      Required = $true;  IsDir = $false },
    @{ Src = 'rust-host\target\release\avyvm-control-center.exe'; Required = $true; IsDir = $false },
    @{ Src = 'windows-host\qemu\acpi\ssdt-thermal.aml'; Required = $true;  IsDir = $false },
    @{ Src = 'windows-host\qemu\deskbridge\deskbridge.exe'; Required = $true; IsDir = $false },
    @{ Src = 'windows-host\qemu\avyhook\AVYHOOK.dp64';  Required = $true;  IsDir = $false },
    @{ Src = 'windows-host\qemu\avyhook\AVYHOOK.dp32';  Required = $true;  IsDir = $false },
    @{ Src = 'windows-host\qemu\avyhook\AVYHOOK_run.exe'; Required = $true; IsDir = $false },
    @{ Src = 'windows-host\qemu\avyhook\avyhook_scrub.exe'; Required = $true; IsDir = $false },
    @{ Src = 'tools\avy-wiper-shield\AvyWiperShield.dll'; Required = $true; IsDir = $false },
    @{ Src = 'tools\avy-wiper-shield\AvySafeLaunch.exe';  Required = $true; IsDir = $false },
    @{ Src = 'tools\avy-wiper-shield\AvyDllHarness.exe';  Required = $true; IsDir = $false },
    @{ Src = 'verification\build\vm-audit.exe';         Required = $true;  IsDir = $false },
    @{ Src = 'debug-audit\build\anti-debug-audit.exe';  Required = $true;  IsDir = $false },
    @{ Src = 'windows-host\virtualbox\payload-cache\OpenSSH-Win64.zip'; Required = $false; IsDir = $false }
)

Write-Host "[BUILD] Staging AvyVM prebuilt runtime assets..." -ForegroundColor Cyan
foreach ($item in $items) {
    $srcFull = Join-Path $Root $item.Src
    $dstFull = Join-Path $stageDir $item.Src
    if (-not (Test-Path -LiteralPath $srcFull)) {
        if ($item.Required) {
            throw "Required asset missing: $srcFull"
        } else {
            Write-Host "[WARN]  Optional asset missing (skipping): $($item.Src)" -ForegroundColor Yellow
            continue
        }
    }
    if ($item.IsDir) {
        New-Item -ItemType Directory -Force -Path $dstFull | Out-Null
        Copy-Item -Path (Join-Path $srcFull '*') -Destination $dstFull -Recurse -Force
    } else {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dstFull) | Out-Null
        Copy-Item -LiteralPath $srcFull -Destination $dstFull -Force
    }
    Write-Host "[OK]    Staged $($item.Src)" -ForegroundColor Green
}

# Remove any stale staged QEMU .new.exe or log files inside runtime-11.1.3 if present
Get-ChildItem -Path $stageDir -Include '*.log','*.new.exe' -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

Write-Host "[ZIP]   Compressing -> $zipPath ..." -ForegroundColor Cyan
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($stageDir, $zipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)

$hash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath $shaPath -Value "$hash  avyvm-runtime-win64.zip" -Encoding ASCII
$sizeMb = [math]::Round((Get-Item -LiteralPath $zipPath).Length / 1MB, 2)
Write-Host "[OK]    Created $zipPath ($sizeMb MiB)" -ForegroundColor Green
Write-Host "[OK]    SHA-256: $hash" -ForegroundColor Green

if ($Publish) {
    $gh = Get-Command gh -ErrorAction SilentlyContinue
    if (-not $gh) {
        throw "GitHub CLI (gh) not found. Install it or publish manually."
    }
    Write-Host "[GH]    Publishing release '$Tag' to $Repo ..." -ForegroundColor Cyan
    $notes = @"
Prebuilt native Windows runtime and guest tools bundle for **AvyVM** (`avyvm-runtime-win64.zip`).

Includes:
- Custom-patched **QEMU 11.1.3 WHPX + SDL2 + slirp** runtime + stealth-patched **OVMF** (`edk2-x86_64-code.fd`)
- Native Rust host suite (`avyvm.exe`, `avyvm-control-center.exe`)
- Custom ACPI thermal SSDT (`ssdt-thermal.aml`)
- Guest tools: `deskbridge.exe`, `AVYHOOK` plugins & scrubber, `AvyWiperShield v2.4`, `vm-audit.exe`, `anti-debug-audit.exe`, and offline `OpenSSH-Win64.zip`

Automatically downloaded and verified by ``Setup-AvyVM.ps1`` / ``Install-AvyVM.bat`` on fresh Windows PCs.
SHA-256: ``$hash``
"@
    $notesFile = Join-Path $OutDir "release-notes.md"
    Set-Content -LiteralPath $notesFile -Value $notes -Encoding UTF8

    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & gh release view $Tag -R $Repo *> $null
    $releaseExists = ($LASTEXITCODE -eq 0)
    $ErrorActionPreference = $prevEap

    if ($releaseExists) {
        Write-Host "[GH]    Release $Tag exists — uploading updated assets (--clobber)..." -ForegroundColor Yellow
        $ErrorActionPreference = 'Continue'
        & gh release upload $Tag $zipPath $shaPath -R $Repo --clobber
        $rc = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        if ($rc -ne 0) { throw "gh release upload failed with exit code $rc" }
        $ErrorActionPreference = 'Continue'
        & gh release edit $Tag -R $Repo --notes-file $notesFile
        $ErrorActionPreference = $prevEap
    } else {
        $ErrorActionPreference = 'Continue'
        & gh release create $Tag $zipPath $shaPath -R $Repo --title "AvyVM Prebuilt Runtime ($Tag)" --notes-file $notesFile
        $rc = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        if ($rc -ne 0) { throw "gh release create failed with exit code $rc" }
    }
    Write-Host "[OK]    Published release $Tag to $Repo!" -ForegroundColor Green
}

# Clean up unpacked staging dir (keep zip & sha256)
Remove-Item -Recurse -Force $stageDir -ErrorAction SilentlyContinue
