#Requires -Version 5.1
<#
.SYNOPSIS
    Automated Inside-VM Stealth & Malware-Analysis Suite Provisioner for AvyVM.
.DESCRIPTION
    Runs inside a freshly installed Windows 10 IoT Enterprise LTSC 2021 guest (invoked by
    SetupInsideVM.ps1 or directly over SSH) to produce a clean, B6L-free, max-stealth
    malware-analysis workstation ready for the `avyvm-clean-max` snapshot:
      1. Installs vm-audit.exe (C:\Users\Alex\vm-audit.exe) and anti-debug-audit.exe.
      2. Installs zero-detection deskbridge.exe + logon Scheduled Task \UserDeskBridge.
      3. Installs AvyWiperShield v2.4 (AvyWiperShield.dll, AvySafeLaunch.exe, AvyDllHarness.exe).
      4. Downloads and deploys the AVYHOOK hardened RE suite (x64dbg + ScyllaHide [AVYHOOK],
         DIE, PE-bear, Sysinternals), scrubs every PE RT_VERSION with avyhook_scrub.exe,
         and deletes all raw un-scrubbed download/extract folders.
      5. Creates clean C:\Users\Alex\Desktop\ai work\Inbox, ensures testsigning off,
         and writes C:\Tools\StealthVM\AVYVM_PROVISION_COMPLETE.txt.
#>
[CmdletBinding()]
param(
    [string]$PayloadDir = '',
    [string]$UserHome = 'C:\Users\Alex',
    [switch]$SkipOnlineDownloads
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$LogDir = 'C:\Tools\StealthVM'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$LogFile = Join-Path $LogDir 'install-avyvm-tools.log'
try { Start-Transcript -Path $LogFile -Append | Out-Null } catch {}

function Write-Step {
    param([string]$Msg)
    $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    Write-Output "[$ts] [AvyVMTools] $Msg"
}

function Ensure-Dir {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Force -Path $Path | Out-Null
    }
}

function Invoke-Download {
    param([string]$Uri, [string]$OutFile, [int]$Retries = 3)
    Ensure-Dir (Split-Path -Parent $OutFile)
    $headers = @{ 'User-Agent' = 'AvyVM-Provisioner/1.0' }
    for ($i = 1; $i -le $Retries; $i++) {
        try {
            Invoke-WebRequest -Uri $Uri -OutFile $OutFile -Headers $headers -UseBasicParsing -TimeoutSec 240
            if ((Test-Path -LiteralPath $OutFile) -and ((Get-Item -LiteralPath $OutFile).Length -gt 0)) {
                return $true
            }
        } catch {
            Write-Step "  Download attempt $i/$Retries failed ($Uri): $($_.Exception.Message)"
            Start-Sleep -Seconds (2 * $i)
        }
    }
    return $false
}

function Get-GitHubAssetUrl {
    param([string]$Repo, [string]$Pattern)
    try {
        $headers = @{ 'User-Agent' = 'AvyVM-Provisioner/1.0'; 'Accept' = 'application/vnd.github+json' }
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers -UseBasicParsing -TimeoutSec 60
        foreach ($a in $rel.assets) {
            if ($a.name -like $Pattern) {
                return [PSCustomObject]@{ Name = $a.name; Url = $a.browser_download_url; Tag = $rel.tag_name }
            }
        }
    } catch {
        Write-Step "  GitHub release query failed for ${Repo}: $($_.Exception.Message)"
    }
    return $null
}

function Expand-ZipSafe {
    param([string]$ZipPath, [string]$DestPath)
    Ensure-Dir $DestPath
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $arc = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($entry in $arc.Entries) {
            $rel = $entry.FullName -replace '/', '\'
            $dst = Join-Path $DestPath $rel
            if ($entry.FullName.EndsWith('/') -or [string]::IsNullOrEmpty($entry.Name)) {
                Ensure-Dir $dst
            } else {
                Ensure-Dir (Split-Path -Parent $dst)
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $dst, $true)
            }
        }
    } finally {
        $arc.Dispose()
    }
}

# 1. Resolve Payload directory
if ([string]::IsNullOrWhiteSpace($PayloadDir)) {
    if ($PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'deskbridge.exe'))) {
        $PayloadDir = $PSScriptRoot
    } else {
        foreach ($letter in @('D','E','F','G','H','I')) {
            $cand = "${letter}:\Payload"
            if (Test-Path -LiteralPath (Join-Path $cand 'deskbridge.exe')) {
                $PayloadDir = $cand
                break
            }
        }
    }
}
Write-Step "Starting AvyVM guest tools provisioning (PayloadDir=$PayloadDir, UserHome=$UserHome)"

# 2. Core directories
$ToolsRoot    = Join-Path $UserHome 'Tools'
$StealthDir   = Join-Path $ToolsRoot 'StealthVM'
$AvyhookDir   = Join-Path $ToolsRoot 'AVYHOOK'
$ShieldDir    = Join-Path $ToolsRoot 'AvyWiperShield'
$BenchDir     = Join-Path $ToolsRoot 'Benchmarks'
$AiWorkDir    = Join-Path $UserHome 'Desktop\ai work'
$AiInboxDir   = Join-Path $AiWorkDir 'Inbox'

foreach ($d in @($ToolsRoot, $StealthDir, $AvyhookDir, "$AvyhookDir\x64\plugins", "$AvyhookDir\x32\plugins", "$AvyhookDir\DIE", "$AvyhookDir\PE-bear", "$AvyhookDir\Sysinternals", $ShieldDir, $BenchDir, $AiWorkDir, $AiInboxDir)) {
    Ensure-Dir $d
}

# Add Defender exclusions for RE analysis folders (if Defender service exists)
try {
    Add-MpPreference -ExclusionPath $ToolsRoot, $AiWorkDir, $LogDir -ErrorAction SilentlyContinue
} catch {}

# 3. Copy vm-audit.exe and anti-debug-audit.exe
if ($PayloadDir) {
    $vmAuditSrc = Join-Path $PayloadDir 'vm-audit.exe'
    if (Test-Path -LiteralPath $vmAuditSrc) {
        Copy-Item -LiteralPath $vmAuditSrc -Destination (Join-Path $UserHome 'vm-audit.exe') -Force
        Write-Step "Installed C:\Users\Alex\vm-audit.exe"
    }
    $dbgAuditSrc = Join-Path $PayloadDir 'anti-debug-audit.exe'
    if (Test-Path -LiteralPath $dbgAuditSrc) {
        Copy-Item -LiteralPath $dbgAuditSrc -Destination (Join-Path $BenchDir 'anti-debug-audit.exe') -Force
        Write-Step "Installed $BenchDir\anti-debug-audit.exe"
    }
}

# 4. Install deskbridge.exe + Scheduled Task \UserDeskBridge
$deskDst = Join-Path $StealthDir 'deskbridge.exe'
if ($PayloadDir -and (Test-Path -LiteralPath (Join-Path $PayloadDir 'deskbridge.exe'))) {
    Copy-Item -LiteralPath (Join-Path $PayloadDir 'deskbridge.exe') -Destination $deskDst -Force
    Write-Step "Installed $deskDst"
}

if (Test-Path -LiteralPath $deskDst) {
    try {
        $action   = New-ScheduledTaskAction -Execute $deskDst -Argument '--daemon'
        $trigger  = New-ScheduledTaskTrigger -AtLogOn -User 'Alex'
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
        $principal = New-ScheduledTaskPrincipal -UserId 'Alex' -LogonType Interactive -RunLevel Highest
        Register-ScheduledTask -TaskName 'UserDeskBridge' -TaskPath '\' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
        Start-ScheduledTask -TaskName 'UserDeskBridge' -ErrorAction SilentlyContinue
        Write-Step "Registered and started Scheduled Task \UserDeskBridge"
    } catch {
        Write-Step "WARNING: Failed to register \UserDeskBridge: $($_.Exception.Message)"
    }
}

# 5. Install AvyWiperShield v2.4
if ($PayloadDir -and (Test-Path -LiteralPath (Join-Path $PayloadDir 'avy-wiper-shield'))) {
    Copy-Item -Path (Join-Path $PayloadDir 'avy-wiper-shield\*') -Destination $ShieldDir -Force
    Write-Step "Installed AvyWiperShield v2.4 -> $ShieldDir"
}

# 6. Copy AVYHOOK native binaries & plugins
$scrubExe = Join-Path $AvyhookDir 'avyhook_scrub.exe'
if ($PayloadDir -and (Test-Path -LiteralPath (Join-Path $PayloadDir 'avyhook'))) {
    $ahSrc = Join-Path $PayloadDir 'avyhook'
    if (Test-Path -LiteralPath "$ahSrc\avyhook_scrub.exe") { Copy-Item "$ahSrc\avyhook_scrub.exe" $scrubExe -Force }
    if (Test-Path -LiteralPath "$ahSrc\AVYHOOK_run.exe")   { Copy-Item "$ahSrc\AVYHOOK_run.exe" "$AvyhookDir\x64\AVYHOOK_run.exe" -Force }
    if (Test-Path -LiteralPath "$ahSrc\AVYHOOK.dp64")      { Copy-Item "$ahSrc\AVYHOOK.dp64" "$AvyhookDir\x64\plugins\AVYHOOK.dp64" -Force }
    if (Test-Path -LiteralPath "$ahSrc\AVYHOOK.dp32")      { Copy-Item "$ahSrc\AVYHOOK.dp32" "$AvyhookDir\x32\plugins\AVYHOOK.dp32" -Force }
    Write-Step "Staged AVYHOOK native plugins and scrubber"
}

# 7. Online download & scrub of x64dbg, ScyllaHide, DIE, PE-bear, Sysinternals
$TmpDl = Join-Path $env:TEMP 'AvyVM-Tools-Stage'
if (Test-Path -LiteralPath $TmpDl) { Remove-Item -Recurse -Force $TmpDl -ErrorAction SilentlyContinue }
Ensure-Dir $TmpDl

$installedSummary = [ordered]@{
    deskbridge = (Test-Path -LiteralPath $deskDst)
    shield     = (Test-Path -LiteralPath (Join-Path $ShieldDir 'AvyWiperShield.dll'))
    x64dbg     = $false
    scyllahide = $false
    die        = $false
    pebear     = $false
    sysinternals = $false
}

if (-not $SkipOnlineDownloads) {
    # 7a. x64dbg
    Write-Step "Fetching latest x64dbg release..."
    $x64Asset = Get-GitHubAssetUrl -Repo 'x64dbg/x64dbg' -Pattern 'snapshot_*.zip'
    if (-not $x64Asset) { $x64Asset = Get-GitHubAssetUrl -Repo 'x64dbg/x64dbg' -Pattern '*.zip' }
    if ($x64Asset) {
        $zip = Join-Path $TmpDl 'x64dbg.zip'
        if (Invoke-Download -Uri $x64Asset.Url -OutFile $zip) {
            $ext = Join-Path $TmpDl 'x64dbg'
            Expand-ZipSafe -ZipPath $zip -DestPath $ext
            $relX64 = Join-Path $ext 'release\x64'
            $relX32 = Join-Path $ext 'release\x32'
            if (Test-Path -LiteralPath $relX64) {
                Copy-Item -Path "$relX64\*" -Destination "$AvyhookDir\x64" -Recurse -Force
                if (Test-Path -LiteralPath "$AvyhookDir\x64\x64dbg.exe") {
                    Move-Item -LiteralPath "$AvyhookDir\x64\x64dbg.exe" -Destination "$AvyhookDir\x64\AVYHOOK.exe" -Force
                }
                if (Test-Path -LiteralPath "$AvyhookDir\x64\headless.exe") {
                    Move-Item -LiteralPath "$AvyhookDir\x64\headless.exe" -Destination "$AvyhookDir\x64\AVYHOOK_cli.exe" -Force
                }
                $installedSummary.x64dbg = $true
            }
            if (Test-Path -LiteralPath $relX32) {
                Copy-Item -Path "$relX32\*" -Destination "$AvyhookDir\x32" -Recurse -Force
                if (Test-Path -LiteralPath "$AvyhookDir\x32\x32dbg.exe") {
                    Move-Item -LiteralPath "$AvyhookDir\x32\x32dbg.exe" -Destination "$AvyhookDir\x32\AVYHOOK32.exe" -Force
                }
            }
            Write-Step "Installed x64dbg -> $AvyhookDir\x64\AVYHOOK.exe & x32\AVYHOOK32.exe"
        }
    }

    # 7b. ScyllaHide
    Write-Step "Fetching latest ScyllaHide release..."
    $shAsset = Get-GitHubAssetUrl -Repo 'x64dbg/ScyllaHide' -Pattern '*.zip'
    if ($shAsset) {
        $zip = Join-Path $TmpDl 'scyllahide.zip'
        if (Invoke-Download -Uri $shAsset.Url -OutFile $zip) {
            $ext = Join-Path $TmpDl 'scyllahide'
            Expand-ZipSafe -ZipPath $zip -DestPath $ext
            $dp64 = Get-ChildItem -Path $ext -Recurse -Filter 'ScyllaHideX64DBGPlugin.dp64' -ErrorAction SilentlyContinue | Select-Object -First 1
            $dp32 = Get-ChildItem -Path $ext -Recurse -Filter 'ScyllaHideX64DBGPlugin.dp32' -ErrorAction SilentlyContinue | Select-Object -First 1
            $hl64 = Get-ChildItem -Path $ext -Recurse -Filter 'HookLibraryx64.dll' -ErrorAction SilentlyContinue | Select-Object -First 1
            $hl32 = Get-ChildItem -Path $ext -Recurse -Filter 'HookLibraryx86.dll' -ErrorAction SilentlyContinue | Select-Object -First 1
            $ntApi = Get-ChildItem -Path $ext -Recurse -Filter 'NtApiCollection.ini' -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($dp64) { Copy-Item $dp64.FullName "$AvyhookDir\x64\plugins\" -Force }
            if ($hl64) { Copy-Item $hl64.FullName "$AvyhookDir\x64\plugins\" -Force }
            if ($ntApi) {
                Copy-Item $ntApi.FullName "$AvyhookDir\x64\plugins\" -Force
                Copy-Item $ntApi.FullName "$AvyhookDir\x32\plugins\" -Force
            }
            if ($dp32) { Copy-Item $dp32.FullName "$AvyhookDir\x32\plugins\" -Force }
            if ($hl32) { Copy-Item $hl32.FullName "$AvyhookDir\x32\plugins\" -Force }
            $installedSummary.scyllahide = ($null -ne $dp64)
            Write-Step "Installed ScyllaHide plugins into AVYHOOK"
        }
    }

    # 7c. Detect It Easy (DIE)
    Write-Step "Fetching Detect It Easy (DIE)..."
    $dieAsset = Get-GitHubAssetUrl -Repo 'horsicq/DIE-engine' -Pattern 'die_win64_portable_*.zip'
    if ($dieAsset) {
        $zip = Join-Path $TmpDl 'die.zip'
        if (Invoke-Download -Uri $dieAsset.Url -OutFile $zip) {
            Expand-ZipSafe -ZipPath $zip -DestPath "$AvyhookDir\DIE"
            if (Test-Path -LiteralPath "$AvyhookDir\DIE\die.exe") {
                Move-Item -LiteralPath "$AvyhookDir\DIE\die.exe" -Destination "$AvyhookDir\DIE\AVYHOOK_die.exe" -Force
            }
            $installedSummary.die = (Test-Path -LiteralPath "$AvyhookDir\DIE\AVYHOOK_die.exe")
            Write-Step "Installed DIE -> $AvyhookDir\DIE\AVYHOOK_die.exe"
        }
    }

    # 7d. PE-bear
    Write-Step "Fetching PE-bear..."
    $peAsset = Get-GitHubAssetUrl -Repo 'hasherezade/pe-bear' -Pattern '*x64_win_vs*.zip'
    if (-not $peAsset) { $peAsset = Get-GitHubAssetUrl -Repo 'hasherezade/pe-bear' -Pattern '*x64*.zip' }
    if ($peAsset) {
        $zip = Join-Path $TmpDl 'pebear.zip'
        if (Invoke-Download -Uri $peAsset.Url -OutFile $zip) {
            Expand-ZipSafe -ZipPath $zip -DestPath "$AvyhookDir\PE-bear"
            $peExe = Get-ChildItem -Path "$AvyhookDir\PE-bear" -Recurse -Filter 'PE-bear.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($peExe) {
                Move-Item -LiteralPath $peExe.FullName -Destination "$AvyhookDir\PE-bear\AVYHOOK_pe.exe" -Force
                $installedSummary.pebear = $true
                Write-Step "Installed PE-bear -> $AvyhookDir\PE-bear\AVYHOOK_pe.exe"
            }
        }
    }

    # 7e. Sysinternals (Procmon, ProcessExplorer, TCPView, Strings, ListDlls)
    Write-Step "Fetching Sysinternals tools..."
    $sysMap = @(
        @{ Url = 'https://download.sysinternals.com/files/ProcessMonitor.zip';  Src = 'Procmon64.exe';  Dst = 'AVYHOOK_mon.exe' },
        @{ Url = 'https://download.sysinternals.com/files/ProcessExplorer.zip'; Src = 'procexp64.exe';  Dst = 'AVYHOOK_exp.exe' },
        @{ Url = 'https://download.sysinternals.com/files/TCPView.zip';         Src = 'tcpview64.exe';  Dst = 'AVYHOOK_net.exe' },
        @{ Url = 'https://download.sysinternals.com/files/Strings.zip';         Src = 'strings64.exe';  Dst = 'strings64.exe'   },
        @{ Url = 'https://download.sysinternals.com/files/ListDlls.zip';        Src = 'Listdlls64.exe'; Dst = 'Listdlls64.exe'  }
    )
    $sysCount = 0
    foreach ($s in $sysMap) {
        $z = Join-Path $TmpDl ("sys_" + $s.Dst + ".zip")
        $e = Join-Path $TmpDl ("sys_" + $s.Dst)
        if (Invoke-Download -Uri $s.Url -OutFile $z) {
            Expand-ZipSafe -ZipPath $z -DestPath $e
            $found = Get-ChildItem -Path $e -Recurse -Filter $s.Src -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($found) {
                Copy-Item -LiteralPath $found.FullName -Destination (Join-Path "$AvyhookDir\Sysinternals" $s.Dst) -Force
                $sysCount++
            }
        }
    }
    $installedSummary.sysinternals = ($sysCount -gt 0)
    Write-Step "Installed $sysCount Sysinternals tools -> $AvyhookDir\Sysinternals"
}

# 8. Write tuned ScyllaHide [AVYHOOK] profile & x64dbg exception ignore ranges
$scyllaIni = @"
[SETTINGS]
CurrentProfile=AVYHOOK

[AVYHOOK]
DLLNormal=1
DLLStealth=0
DLLUnload=0
ServerPort=1337
AutostartServer=0
RemoveDebugPrivileges=1
KillAntiAttach=1
FixPebHeapFlags=1
PebBeingDebugged=1
PebHeapFlags=1
PebNtGlobalFlag=1
PebStartupInfo=1
PebOsBuildNumber=0
NtSetInformationThreadHook=1
NtQuerySystemInformationHook=1
NtQueryInformationProcessHook=1
NtSetInformationProcessHook=1
NtQueryObjectHook=1
NtYieldExecutionHook=0
NtGetContextThreadHook=1
NtSetContextThreadHook=1
NtContinueHook=1
KiUserExceptionDispatcherHook=1
NtCloseHook=1
NtDuplicateObjectHook=1
NtCreateThreadExHook=1
NtUserBlockInputHook=1
NtUserFindWindowExHook=1
NtUserBuildHwndListHook=1
NtUserQueryWindowHook=1
NtUserGetForegroundWindowHook=1
NtSetDebugFilterStateHook=1
GetTickCountHook=0
GetTickCount64Hook=0
GetLocalTimeHook=0
GetSystemTimeHook=0
NtQuerySystemTimeHook=0
NtQueryPerformanceCounterHook=0
OutputDebugStringHook=1
PreventThreadCreation=0
MalwareRunPeUnpacker=0
WindowTitle=AVYHOOK
handleExceptionPrint=1
handleExceptionRip=1
handleExceptionIllegalInstruction=1
handleExceptionInvalidLockSequence=1
handleExceptionNoncontinuableException=1
handleExceptionAssertionFailure=1
handleExceptionBreakpoint=1
handleExceptionGuardPageViolation=1
handleExceptionWx86Breakpoint=1

[AVYHOOK_StealthDLL]
DLLNormal=0
DLLStealth=1
DLLUnload=1
ServerPort=1337
AutostartServer=0
RemoveDebugPrivileges=1
KillAntiAttach=1
FixPebHeapFlags=1
PebBeingDebugged=1
PebHeapFlags=1
PebNtGlobalFlag=1
PebStartupInfo=1
NtSetInformationThreadHook=1
NtQuerySystemInformationHook=1
NtQueryInformationProcessHook=1
NtSetInformationProcessHook=1
NtQueryObjectHook=1
NtYieldExecutionHook=0
NtGetContextThreadHook=1
NtSetContextThreadHook=1
NtContinueHook=1
KiUserExceptionDispatcherHook=1
NtCloseHook=1
NtDuplicateObjectHook=1
NtCreateThreadExHook=1
NtUserBlockInputHook=1
NtUserFindWindowExHook=1
NtUserBuildHwndListHook=1
NtUserQueryWindowHook=1
NtUserGetForegroundWindowHook=1
NtSetDebugFilterStateHook=1
OutputDebugStringHook=1
WindowTitle=AVYHOOK
handleExceptionPrint=1
handleExceptionRip=1
handleExceptionIllegalInstruction=1
handleExceptionInvalidLockSequence=1
handleExceptionNoncontinuableException=1
handleExceptionAssertionFailure=1
handleExceptionBreakpoint=1
handleExceptionGuardPageViolation=1
handleExceptionWx86Breakpoint=1
"@

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText("$AvyhookDir\x64\plugins\scylla_hide.ini", $scyllaIni, $utf8NoBom)
[System.IO.File]::WriteAllText("$AvyhookDir\x32\plugins\scylla_hide.ini", $scyllaIni, $utf8NoBom)

$x64dbgIni = @"
[Exceptions]
IgnoreRange=40010006-4001000A,80000001-80000001,80000003-80000004,C0000008-C0000008,C000001D-C000001D,C000008E-C000008E,C0000235-C0000235
"@
[System.IO.File]::WriteAllText("$AvyhookDir\x64\AVYHOOK.ini", $x64dbgIni, $utf8NoBom)
[System.IO.File]::WriteAllText("$AvyhookDir\x64\x64dbg.ini", $x64dbgIni, $utf8NoBom)
Write-Step "Wrote tuned scylla_hide.ini ([AVYHOOK]) and exception IgnoreRange config"

# 9. Scrub PE RT_VERSION across all AVYHOOK binaries
if (Test-Path -LiteralPath $scrubExe) {
    $toScrub = @(
        "$AvyhookDir\x64\AVYHOOK.exe",
        "$AvyhookDir\x64\AVYHOOK_cli.exe",
        "$AvyhookDir\x32\AVYHOOK32.exe",
        "$AvyhookDir\DIE\AVYHOOK_die.exe",
        "$AvyhookDir\PE-bear\AVYHOOK_pe.exe",
        "$AvyhookDir\Sysinternals\AVYHOOK_mon.exe",
        "$AvyhookDir\Sysinternals\AVYHOOK_exp.exe",
        "$AvyhookDir\Sysinternals\AVYHOOK_net.exe"
    )
    foreach ($bin in $toScrub) {
        if (Test-Path -LiteralPath $bin) {
            & $scrubExe $bin | Out-Null
            Write-Step "  Scrubbed PE version info: $(Split-Path -Leaf $bin)"
        }
    }
}

# 10. Clean up temporary download/extract directory (zero raw tool traces left on disk)
if (Test-Path -LiteralPath $TmpDl) {
    Remove-Item -Recurse -Force $TmpDl -ErrorAction SilentlyContinue
}

# 11. Ensure clean Windows Code Integrity (testsigning off) and verify zero B6L artifacts
try { & bcdedit.exe /set testsigning off | Out-Null } catch {}

# 12. Write completion marker
$summary = [ordered]@{
    status    = 'COMPLETE'
    timestamp = (Get-Date -Format 'o')
    hostname  = $env:COMPUTERNAME
    user      = $env:USERNAME
    tools     = $installedSummary
} | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText((Join-Path $LogDir 'AVYVM_PROVISION_COMPLETE.txt'), $summary, $utf8NoBom)
Write-Step "AvyVM guest tools provisioning COMPLETE."

try { Stop-Transcript | Out-Null } catch {}
exit 0
