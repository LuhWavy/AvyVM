<#
.SYNOPSIS
    One-click setup for AvyVM on ANY fresh Windows 10/11 PC or laptop.
.DESCRIPTION
    Works both on a brand-new Windows PC (cloned from GitHub with ONLY a Windows 10 IoT
    Enterprise LTSC 2021 ISO) AND on portable bundles:
      1. Checks/enables Windows Hypervisor Platform (WHPX), Python 3, and OpenSSH Client.
      2. Automatically downloads & SHA-256 verifies the prebuilt AvyVM runtime bundle
         (custom QEMU 11.1.3 WHPX + stealth OVMF + Rust Control Center/CLI + deskbridge +
         AVYHOOK + AvyWiperShield + audit tools) from GitHub Releases (LuhWavy/AvyVM) if missing.
      3. Generates a fresh device-unique Ed25519 SSH keypair (or repairs ACLs if present).
      4. If no VM disk exists yet (or -FreshInstall is passed), prompts for your Windows 10
         LTSC ISO (auto-detect or native file picker) and runs zero-touch unattended Windows
         installation + full stealth/AVYHOOK/AvyWiperShield provisioning + captures ONE clean,
         B6L-free, ready snapshot (`avyvm-clean-max` with synced UEFI vars).
      5. Generates device-matched SMBIOS tables, writes MCP config, and installs the clean
         Desktop\AvyVM.exe launcher + Desktop\AvyVM\ folder.
.EXAMPLE
    .\Setup-AvyVM.ps1 -IsoPath "C:\ISOs\Win10_IoT_Enterprise_LTSC_2021_x64.iso"
.EXAMPLE
    .\Setup-AvyVM.ps1
#>
[CmdletBinding()]
param(
    [string]$IsoPath = '',
    [string]$ReleaseTag = 'v1.0.0-runtime',
    [string]$GitHubRepo = 'LuhWavy/AvyVM',
    [string]$SnapshotName = 'avyvm-clean-max',
    [int]$DiskSizeGB = 80,
    [switch]$FreshInstall,
    [switch]$SkipRuntimeDownload,
    [switch]$SkipProvision,
    [switch]$SkipDesktop
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host ""
Write-Host "============================================================" -ForegroundColor DarkGray
Write-Host "  AvyVM Fresh-Windows & Portable Setup" -ForegroundColor White
Write-Host "  Root: $Root" -ForegroundColor Gray
Write-Host "============================================================" -ForegroundColor DarkGray

function Refresh-SessionPath {
    $m = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $u = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = "$m;$u"
}

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Select-IsoInteractive {
    # 1. Check if user dropped an ISO in repo root or .\iso\
    foreach ($dir in @($Root, (Join-Path $Root 'iso'))) {
        if (Test-Path -LiteralPath $dir) {
            $cand = Get-ChildItem -Path $dir -Filter '*.iso' -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.Name -notmatch 'autounattend' } |
                    Sort-Object Length -Descending | Select-Object -First 1
            if ($cand) {
                Write-Host "[ISO]  Auto-detected ISO: $($cand.FullName)" -ForegroundColor Cyan
                return $cand.FullName
            }
        }
    }

    # 2. Native Windows File Picker dialog
    try {
        Add-Type -AssemblyName System.Windows.Forms
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Title = 'Select Windows 10 IoT Enterprise LTSC 2021 ISO'
        $dlg.Filter = 'ISO Disc Images (*.iso)|*.iso|All Files (*.*)|*.*'
        $dlg.InitialDirectory = [Environment]::GetFolderPath('UserProfile') + '\Downloads'
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            return $dlg.FileName
        }
    } catch {}

    # 3. Fallback console prompt
    $typed = Read-Host "Enter full path to your Windows 10 IoT Enterprise LTSC 2021 .iso"
    return $typed.Trim('"').Trim("'")
}

# ----------------------------------------------------------------------------
# 1. Detect Host Hardware & Stealth Tier
# ----------------------------------------------------------------------------
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$ramMb = [int][math]::Floor($os.TotalVisibleMemorySize / 1024)
$ramGb = [math]::Round($ramMb / 1024, 1)
$logical = [int]$cpu.NumberOfLogicalProcessors
$vendor = if ($cpu.Manufacturer) { $cpu.Manufacturer } else { 'GenuineIntel' }
Write-Host "[HOST] CPU: $($cpu.Name) ($logical threads, $vendor) | RAM: $ramGb GiB" -ForegroundColor Cyan

if ($ramMb -ge 28000) { $guestRam = 12288 }
elseif ($ramMb -ge 14000) { $guestRam = 8192 }
elseif ($ramMb -ge 10000) { $guestRam = 6144 }
else { $guestRam = 4096 }

if ($logical -ge 12)     { $cores = 6; $l3 = 12288; $sku = 'i7-9750H (6C/12T)' }
elseif ($logical -ge 8)  { $cores = 4; $l3 = 8192;  $sku = 'i5-9300H (4C/8T)' }
elseif ($logical -ge 4)  { $cores = 4; $l3 = 6144;  $sku = 'i5-7300HQ (4C/4T)' }
else                     { $cores = 2; $l3 = 3072;  $sku = 'i3-7100U (2C/2T)' }
Write-Host "[TIER] Auto stealth profile -> $guestRam MiB RAM | $sku" -ForegroundColor Green

# ----------------------------------------------------------------------------
# 2. Bootstrap Fresh-Windows Prerequisites (WHPX, Python 3, OpenSSH Client)
# ----------------------------------------------------------------------------
$whpxOk = $false
try {
    $feat = Get-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -ErrorAction Stop
    $whpxOk = ($feat.State -eq 'Enabled')
} catch {
    $whpxOk = Test-Path "$env:SystemRoot\System32\WinHvPlatform.dll"
}

if ($whpxOk) {
    Write-Host "[OK]   Windows Hypervisor Platform (WHPX) enabled" -ForegroundColor Green
} else {
    Write-Host "[WARN] Windows Hypervisor Platform (WHPX) is NOT enabled." -ForegroundColor Yellow
    if (Test-IsAdmin) {
        Write-Host "[FIX]  Enabling HypervisorPlatform now..." -ForegroundColor Cyan
        $res = Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All -NoRestart
        if ($res.RestartNeeded) {
            Write-Host ""
            Write-Host "[REBOOT REQUIRED] Windows Hypervisor Platform was enabled." -ForegroundColor Yellow
            Write-Host "Please reboot Windows once, then re-run Install-AvyVM.bat / Setup-AvyVM.ps1." -ForegroundColor White
            exit 0
        }
    } else {
        Write-Host "[FIX]  Requesting Administrator elevation to enable Windows Hypervisor Platform..." -ForegroundColor Cyan
        Start-Process powershell.exe -Verb RunAs -Wait -ArgumentList '-NoProfile -Command "Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All -NoRestart"'
        Write-Host ""
        Write-Host "[REBOOT REQUIRED] Please reboot Windows once so WHPX activates, then re-run Install-AvyVM.bat." -ForegroundColor Yellow
        exit 0
    }
}

# Python 3
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) {
    Write-Host "[FIX]  Python 3 not found — installing Python 3.12 via winget..." -ForegroundColor Cyan
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        & winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
        $ErrorActionPreference = $prev
        Refresh-SessionPath
        $py = Get-Command python -ErrorAction SilentlyContinue
    }
    if (-not $py) {
        throw "Python 3 is required. Install Python 3.12 from https://python.org or run: winget install Python.Python.3.12"
    }
}
Write-Host "[OK]   Python 3 detected ($($py.Source))" -ForegroundColor Green

# OpenSSH Client
$ssh = Get-Command ssh -ErrorAction SilentlyContinue
$sshKeygen = Get-Command ssh-keygen -ErrorAction SilentlyContinue
if (-not $ssh -or -not $sshKeygen) {
    Write-Host "[FIX]  OpenSSH Client not found — installing Windows OpenSSH Client capability..." -ForegroundColor Cyan
    if (Test-IsAdmin) {
        Add-WindowsCapability -Online -Name 'OpenSSH.Client~~~~0.0.1.0' | Out-Null
    } else {
        Start-Process powershell.exe -Verb RunAs -Wait -ArgumentList '-NoProfile -Command "Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0"'
    }
    Refresh-SessionPath
    $ssh = Get-Command ssh -ErrorAction SilentlyContinue
    $sshKeygen = Get-Command ssh-keygen -ErrorAction SilentlyContinue
    if (-not $ssh) { throw "Windows OpenSSH Client is required (Settings -> Optional Features -> OpenSSH Client)." }
}
Write-Host "[OK]   OpenSSH Client detected" -ForegroundColor Green

# ----------------------------------------------------------------------------
# 3. Download & Verify Prebuilt Runtime Bundle from GitHub Releases (if missing)
# ----------------------------------------------------------------------------
$qemuExe    = Join-Path $Root 'windows-host\qemu-native\runtime-11.1.3\qemu-system-x86_64.exe'
$qemuImg    = Join-Path $Root 'windows-host\qemu-native\runtime-11.1.3\qemu-img.exe'
$rustUi     = Join-Path $Root 'rust-host\target\release\avyvm-control-center.exe'
$rustCli    = Join-Path $Root 'rust-host\target\release\avyvm.exe'
$deskExeBin = Join-Path $Root 'windows-host\qemu\deskbridge\deskbridge.exe'
$avyDp64    = Join-Path $Root 'windows-host\qemu\avyhook\AVYHOOK.dp64'
$shieldDll  = Join-Path $Root 'tools\avy-wiper-shield\AvyWiperShield.dll'

$needRuntime = @($qemuExe, $qemuImg, $rustUi, $rustCli, $deskExeBin, $avyDp64, $shieldDll) | Where-Object { -not (Test-Path -LiteralPath $_) }

if ($needRuntime.Count -gt 0 -and -not $SkipRuntimeDownload) {
    Write-Host "[DL]   Missing $($needRuntime.Count) prebuilt binary asset(s) — fetching '$ReleaseTag' from $GitHubRepo..." -ForegroundColor Cyan
    $dlDir = Join-Path $env:TEMP 'AvyVM-Runtime-Download'
    if (Test-Path -LiteralPath $dlDir) { Remove-Item -Recurse -Force $dlDir }
    New-Item -ItemType Directory -Force -Path $dlDir | Out-Null

    $zipFile = Join-Path $dlDir 'avyvm-runtime-win64.zip'
    $shaFile = Join-Path $dlDir 'avyvm-runtime-win64.zip.sha256'

    $gh = Get-Command gh -ErrorAction SilentlyContinue
    if (-not $gh -and (Get-Command winget -ErrorAction SilentlyContinue)) {
        Write-Host "[FIX]  Installing GitHub CLI (gh) for private release download..." -ForegroundColor Cyan
        $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        & winget install -e --id GitHub.cli --accept-package-agreements --accept-source-agreements
        $ErrorActionPreference = $prev
        Refresh-SessionPath
        $gh = Get-Command gh -ErrorAction SilentlyContinue
    }

    $downloaded = $false
    if ($gh) {
        $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        & gh auth status *> $null
        $authed = ($LASTEXITCODE -eq 0)
        $ErrorActionPreference = $prev

        if (-not $authed) {
            Write-Host "[AUTH] Private repo $GitHubRepo requires GitHub sign-in. Opening 'gh auth login'..." -ForegroundColor Yellow
            & gh auth login -p https -w
        }

        $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        & gh release download $ReleaseTag -R $GitHubRepo -p 'avyvm-runtime-win64.zip*' -D $dlDir --clobber
        $rc = $LASTEXITCODE
        $ErrorActionPreference = $prev
        if ($rc -eq 0 -and (Test-Path -LiteralPath $zipFile)) {
            $downloaded = $true
        }
    }

    if (-not $downloaded -and $env:GITHUB_TOKEN) {
        Write-Host "[DL]   Falling back to GITHUB_TOKEN API download..." -ForegroundColor Cyan
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $hdr = @{ Authorization = "Bearer $($env:GITHUB_TOKEN)"; 'User-Agent' = 'AvyVM-Setup/1.0'; Accept = 'application/vnd.github+json' }
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$GitHubRepo/releases/tags/$ReleaseTag" -Headers $hdr
        foreach ($asset in $rel.assets) {
            if ($asset.name -in @('avyvm-runtime-win64.zip', 'avyvm-runtime-win64.zip.sha256')) {
                $dlHdr = @{ Authorization = "Bearer $($env:GITHUB_TOKEN)"; 'User-Agent' = 'AvyVM-Setup/1.0'; Accept = 'application/octet-stream' }
                Invoke-WebRequest -Uri $asset.url -Headers $dlHdr -OutFile (Join-Path $dlDir $asset.name) -UseBasicParsing
            }
        }
        $downloaded = (Test-Path -LiteralPath $zipFile)
    }

    if (-not $downloaded) {
        throw "Could not download avyvm-runtime-win64.zip from $GitHubRepo ($ReleaseTag). Ensure you are logged into GitHub ('gh auth login') with access to $GitHubRepo."
    }

    # Verify SHA-256 if checksum file was downloaded
    if (Test-Path -LiteralPath $shaFile) {
        $expectedHash = ((Get-Content -LiteralPath $shaFile -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
        $actualHash   = (Get-FileHash -LiteralPath $zipFile -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($expectedHash -ne $actualHash) {
            throw "SHA-256 mismatch on avyvm-runtime-win64.zip! Expected $expectedHash, got $actualHash."
        }
        Write-Host "[OK]   Verified SHA-256: $actualHash" -ForegroundColor Green
    }

    Write-Host "[UNZIP] Extracting prebuilt AvyVM runtime into $Root ..." -ForegroundColor Cyan
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $arc = [System.IO.Compression.ZipFile]::OpenRead($zipFile)
    try {
        foreach ($entry in $arc.Entries) {
            $rel = $entry.FullName -replace '/', '\'
            $dst = Join-Path $Root $rel
            if ($entry.FullName.EndsWith('/') -or [string]::IsNullOrEmpty($entry.Name)) {
                New-Item -ItemType Directory -Force -Path $dst | Out-Null
            } else {
                New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dst) | Out-Null
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $dst, $true)
            }
        }
    } finally {
        $arc.Dispose()
    }
    Remove-Item -Recurse -Force $dlDir -ErrorAction SilentlyContinue
    Write-Host "[OK]   Prebuilt QEMU 11.1.3 + OVMF + Rust + Guest tools installed" -ForegroundColor Green
} else {
    Write-Host "[OK]   All prebuilt QEMU 11.1.3 + Rust + Guest binaries present" -ForegroundColor Green
}

# ----------------------------------------------------------------------------
# 4. Ensure Device-Unique Ed25519 SSH Keypair & Locked NTFS ACLs
# ----------------------------------------------------------------------------
$keysDir = Join-Path $Root 'ai-control\keys'
$sshKey  = Join-Path $keysDir 'vm_ed25519'
$sshPub  = "$sshKey.pub"
New-Item -ItemType Directory -Force -Path $keysDir | Out-Null

if (-not (Test-Path -LiteralPath $sshKey)) {
    Write-Host "[KEY]  Generating fresh device-unique Ed25519 SSH keypair..." -ForegroundColor Cyan
    & ssh-keygen -t ed25519 -N '""' -C "avyvm-$env:COMPUTERNAME" -f $sshKey | Out-Null
    Write-Host "[OK]   Generated $sshKey" -ForegroundColor Green
}
& icacls $sshKey /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null
Write-Host "[OK]   SSH key ACL locked to current user ($env:USERNAME)" -ForegroundColor Green

# ----------------------------------------------------------------------------
# 5. Provision Fresh Windows 10 LTSC VM if Disks Don't Exist Yet
# ----------------------------------------------------------------------------
$baseImg = Join-Path $Root 'windows-host\qemu\disk\win10-ltsc-copy.qcow2'
$ovlImg  = Join-Path $Root 'windows-host\qemu\disk\win10-ltsc-session.qcow2'

$needProvision = $FreshInstall -or (-not (Test-Path -LiteralPath $baseImg)) -or (-not (Test-Path -LiteralPath $ovlImg))
if ($needProvision -and -not $SkipProvision) {
    if ([string]::IsNullOrWhiteSpace($IsoPath)) {
        Write-Host ""
        Write-Host "[ISO]  No VM disk found yet. Select your Windows 10 IoT Enterprise LTSC 2021 ISO..." -ForegroundColor Cyan
        $IsoPath = Select-IsoInteractive
    }
    if ([string]::IsNullOrWhiteSpace($IsoPath) -or -not (Test-Path -LiteralPath $IsoPath)) {
        throw "A valid Windows 10 IoT Enterprise LTSC 2021 .iso is required to build the VM (pass -IsoPath <path>)."
    }

    $provScript = Join-Path $Root 'windows-host\qemu\Provision-FreshVM.ps1'
    $provArgs = @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $provScript,
        '-IsoPath', $IsoPath,
        '-DiskSizeGB', "$DiskSizeGB",
        '-SnapshotName', $SnapshotName
    )
    if ($FreshInstall) { $provArgs += '-Force' }
    & powershell.exe @provArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Fresh VM provisioning failed with exit code $LASTEXITCODE"
    }
}

# ----------------------------------------------------------------------------
# 6. Verify Relative QCOW2 Backing Path (Portable across drives/folders)
# ----------------------------------------------------------------------------
if ((Test-Path -LiteralPath $qemuImg) -and (Test-Path -LiteralPath $ovlImg) -and (Test-Path -LiteralPath $baseImg)) {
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

# ----------------------------------------------------------------------------
# 7. Generate Device-Matched SMBIOS Tables & MCP Config Snippet
# ----------------------------------------------------------------------------
$smbiosScript = Join-Path $Root 'windows-host\qemu\generate_stealth_smbios.py'
if ($py -and (Test-Path -LiteralPath $smbiosScript)) {
    & python $smbiosScript --memory $guestRam --cores $cores --l3-kb $l3
}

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

# ----------------------------------------------------------------------------
# 8. Install Clean Desktop Layout (Desktop\AvyVM.exe + Desktop\AvyVM\)
# ----------------------------------------------------------------------------
if (-not $SkipDesktop) {
    $desk = [Environment]::GetFolderPath('Desktop')
    $avyDir = Join-Path $desk 'AvyVM'
    $scriptsDir = Join-Path $avyDir 'Scripts'
    $dropDir = Join-Path $avyDir 'VM-Drop'
    $dlDir = Join-Path $avyDir 'VM-Downloads'
    New-Item -ItemType Directory -Force -Path $avyDir, $scriptsDir, $dropDir, $dlDir | Out-Null

    Set-Content -Path (Join-Path $avyDir '.avyvm-root') -Value $Root -Encoding UTF8

    $projLink = Join-Path $avyDir 'Project'
    if (Test-Path -LiteralPath $projLink) { cmd /c "rmdir `"$projLink`"" 2>$null | Out-Null }
    cmd /c "mklink /J `"$projLink`" `"$Root`"" | Out-Null

    if (Test-Path -LiteralPath $rustUi) {
        $deskExe = Join-Path $desk 'AvyVM.exe'
        try {
            Copy-Item -Path $rustUi -Destination $deskExe -Force
            Write-Host "[OK]   Installed Desktop launcher: $deskExe" -ForegroundColor Green
        } catch {
            Write-Host "[WARN] Could not overwrite Desktop\AvyVM.exe (close AvyVM Control Center first)" -ForegroundColor Yellow
        }
    }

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
    $restoreBat = @"
@echo off
setlocal
"$rustCli" snapshot restore $SnapshotName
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
    Set-Content -Path (Join-Path $scriptsDir 'Restore Clean Snapshot.bat') -Value $restoreBat -Encoding ASCII
    Set-Content -Path (Join-Path $scriptsDir 'VM SSH Shell.bat') -Value $sshBat -Encoding ASCII
    Write-Host "[OK]   Installed clean Desktop\AvyVM\ folder (VM-Drop, VM-Downloads, Project, Scripts)" -ForegroundColor Green
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor DarkGray
Write-Host "  [READY] AvyVM is 100% set up and ready!" -ForegroundColor Green
Write-Host "  - Launch UI     : Double-click Desktop\AvyVM.exe" -ForegroundColor White
Write-Host "  - Clean Snapshot: $SnapshotName (stealthy, B6L-free)" -ForegroundColor White
Write-Host "============================================================" -ForegroundColor DarkGray
Write-Host ""
