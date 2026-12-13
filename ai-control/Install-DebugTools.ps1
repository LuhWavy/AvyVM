<#
.SYNOPSIS
    Installs and configures reverse-engineering & debugging tools inside the Windows 10 VM.

.DESCRIPTION
    Idempotent, Windows PowerShell 5.1-compatible installer that places all tools cleanly
    under C:\Tools\Debug\ without adding Startup entries, Scheduled Tasks, background services,
    or modifying system PATH (keeping idle VM stealth clean).

    Components installed by default:
      1. Debugging Tools for Windows (cdb.exe, windbg.exe, dbgsrv.exe, kd.exe)
      2. x64dbg + ScyllaHide anti-anti-debug plugin wired into x64/x32 plugins folders
      3. Sysinternals Suite core (Procmon64, procexp64, strings64, Winobj64, handle64, autorunsc64)

    Optional switches (disabled by default):
      -IncludePython    Installs isolated Python 3 + frida-tools under C:\Tools\Debug\Python3
      -ConfigureKDNet   Enables KDNet kernel debugging via bcdedit (OFF by default for stealth!)

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Install-DebugTools.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Install-DebugTools.ps1 -IncludePython

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Install-DebugTools.ps1 -ConfigureKDNet -KDNetHostIP 10.0.2.2 -KDNetPort 50000
#>

[CmdletBinding()]
param(
    [string]$InstallRoot = "C:\Tools\Debug",
    [switch]$IncludePython,
    [switch]$ConfigureKDNet,
    [string]$KDNetHostIP = "10.0.2.2",
    [int]$KDNetPort = 50000,
    [string]$KDNetKey = "",
    [switch]$SkipWinDbg,
    [switch]$SkipX64dbg,
    [switch]$SkipSysinternals,
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Windows 10 LTSC PS 5.1 defaults to TLS 1.0 unless explicitly raised.
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$ProgressPreference = "SilentlyContinue"
$TempDir = Join-Path $env:TEMP "StealthVM-DebugTools-Install"
$ManifestPath = Join-Path $InstallRoot "install-manifest.json"

function Write-Info {
    param([string]$Message)
    Write-Host ("[INFO]  " + $Message) -ForegroundColor Cyan
}

function Write-Ok {
    param([string]$Message)
    Write-Host ("[OK]    " + $Message) -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host ("[WARN]  " + $Message) -ForegroundColor Yellow
}

function Write-Fail {
    param([string]$Message)
    Write-Host ("[FAIL]  " + $Message) -ForegroundColor Red
}

function Test-IsAdmin {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Ensure-Directory {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
}

function Invoke-SafeDownload {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [int]$Retries = 3
    )
    Ensure-Directory -Path (Split-Path -Parent $OutFile)
    $headers = @{ "User-Agent" = "StealthVM-DebugTools-Installer/1.0" }
    for ($attempt = 1; $attempt -le $Retries; $attempt++) {
        try {
            Invoke-WebRequest -Uri $Uri -OutFile $OutFile -Headers $headers -UseBasicParsing -TimeoutSec 300
            if ((Test-Path -LiteralPath $OutFile) -and ((Get-Item -LiteralPath $OutFile).Length -gt 0)) {
                return $true
            }
        } catch {
            Write-Warn ("Download attempt {0}/{1} failed for {2}: {3}" -f $attempt, $Retries, $Uri, $_.Exception.Message)
            if ($attempt -lt $Retries) {
                Start-Sleep -Seconds (3 * $attempt)
            }
        }
    }
    return $false
}

function Get-GitHubLatestAsset {
    param(
        [Parameter(Mandatory = $true)][string]$Repo,
        [Parameter(Mandatory = $true)][string]$AssetPattern
    )
    $apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
    $headers = @{
        "User-Agent" = "StealthVM-DebugTools-Installer/1.0"
        "Accept"     = "application/vnd.github+json"
    }
    $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers -UseBasicParsing -TimeoutSec 60
    foreach ($asset in $release.assets) {
        if ($asset.name -like $AssetPattern) {
            return [PSCustomObject]@{
                Tag  = $release.tag_name
                Name = $asset.name
                Url  = $asset.browser_download_url
            }
        }
    }
    return $null
}

function Expand-ZipClean {
    param(
        [Parameter(Mandatory = $true)][string]$ZipPath,
        [Parameter(Mandatory = $true)][string]$DestPath
    )
    Ensure-Directory -Path $DestPath
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    # Use .NET ZipFile extraction (handles overwriting reliably in PS 5.1)
    $archive = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($entry in $archive.Entries) {
            $relPath = $entry.FullName -replace '/', '\'
            $targetPath = Join-Path $DestPath $relPath
            if ($entry.FullName.EndsWith("/") -or [string]::IsNullOrEmpty($entry.Name)) {
                Ensure-Directory -Path $targetPath
            } else {
                Ensure-Directory -Path (Split-Path -Parent $targetPath)
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $targetPath, $true)
            }
        }
    } finally {
        $archive.Dispose()
    }
}

# ----------------------------------------------------------------------
# 1. Debugging Tools for Windows (cdb.exe, windbg.exe, dbgsrv.exe, kd.exe)
# ----------------------------------------------------------------------
function Install-DebuggingTools {
    $result = [ordered]@{
        installed = $false
        method    = "none"
        root      = ""
        binaries  = [ordered]@{}
        notes     = ""
    }

    $sdkDebuggers = "C:\Program Files (x86)\Windows Kits\10\Debuggers"
    $linkRoot = Join-Path $InstallRoot "WinDbg"

    $existingX64 = Join-Path $sdkDebuggers "x64\cdb.exe"
    $localX64 = Join-Path $linkRoot "x64\cdb.exe"

    if (-not $Force -and ((Test-Path -LiteralPath $existingX64) -or (Test-Path -LiteralPath $localX64))) {
        Write-Ok "Debugging Tools for Windows already installed."
        $result.method = "existing"
    } else {
        Write-Info "Installing Debugging Tools for Windows (OptionId.WindowsDesktopDebuggers)..."
        $installedViaWinget = $false

        $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
        if ($winget) {
            try {
                Write-Info "Attempting WinGet install of Windows SDK Debugging Tools..."
                $wgArgs = @(
                    "install", "--id", "Microsoft.WindowsSDK.10.0.22621",
                    "--silent", "--accept-package-agreements", "--accept-source-agreements",
                    "--override", "/features OptionId.WindowsDesktopDebuggers /q /norestart"
                )
                $p = Start-Process -FilePath $winget.Source -ArgumentList $wgArgs -Wait -PassThru -NoNewWindow
                if ($p.ExitCode -eq 0 -and (Test-Path -LiteralPath $existingX64)) {
                    $installedViaWinget = $true
                    $result.method = "winget"
                }
            } catch {
                Write-Warn ("WinGet attempt failed, falling back to direct Microsoft SDK installer: " + $_.Exception.Message)
            }
        }

        if (-not $installedViaWinget) {
            $sdkUrls = @(
                "https://go.microsoft.com/fwlink/?linkid=2196241",
                "https://go.microsoft.com/fwlink/p/?linkid=2120843"
            )
            $sdkExe = Join-Path $TempDir "winsdksetup.exe"
            $downloaded = $false
            foreach ($u in $sdkUrls) {
                Write-Info ("Downloading official Microsoft winsdksetup.exe from " + $u)
                if (Invoke-SafeDownload -Uri $u -OutFile $sdkExe) {
                    $downloaded = $true
                    break
                }
            }

            if ($downloaded) {
                if (-not (Test-IsAdmin)) {
                    Write-Warn "Administrator privileges are typically required for winsdksetup.exe."
                }
                Write-Info "Running silent Debugging Tools feature install (this may take 1-3 minutes)..."
                $proc = Start-Process -FilePath $sdkExe -ArgumentList "/features OptionId.WindowsDesktopDebuggers /q /norestart" -Wait -PassThru -NoNewWindow
                Write-Info ("winsdksetup.exe exited with code " + $proc.ExitCode)
                if (Test-Path -LiteralPath $existingX64) {
                    $result.method = "winsdksetup"
                } else {
                    $result.notes = "winsdksetup.exe exited with code $($proc.ExitCode); verify network/elevation."
                }
            } else {
                $result.notes = "Failed to download winsdksetup.exe."
                Write-Fail $result.notes
            }
        }
    }

    # Create clean junction C:\Tools\Debug\WinDbg -> Windows Kits Debuggers if available
    if (Test-Path -LiteralPath $sdkDebuggers) {
        if (-not (Test-Path -LiteralPath $linkRoot)) {
            try {
                cmd.exe /c "mklink /J `"$linkRoot`" `"$sdkDebuggers`"" | Out-Null
            } catch {
                Write-Warn ("Could not create junction {0}: {1}" -f $linkRoot, $_.Exception.Message)
            }
        }
        $result.root = if (Test-Path -LiteralPath $linkRoot) { $linkRoot } else { $sdkDebuggers }
    } elseif (Test-Path -LiteralPath $linkRoot) {
        $result.root = $linkRoot
    }

    $expectedBins = @("cdb.exe", "windbg.exe", "dbgsrv.exe", "kd.exe")
    $allFound = $true
    foreach ($bin in $expectedBins) {
        $binPath = ""
        if (-not [string]::IsNullOrEmpty($result.root)) {
            $cand = Join-Path $result.root ("x64\" + $bin)
            if (Test-Path -LiteralPath $cand) {
                $binPath = $cand
            }
        }
        $result.binaries[$bin] = $binPath
        if ([string]::IsNullOrEmpty($binPath)) {
            $allFound = $false
            Write-Warn ("Debugging tool not found: " + $bin)
        } else {
            Write-Ok ("Verified " + $bin + " -> " + $binPath)
        }
    }
    $result.installed = $allFound
    return $result
}

# ----------------------------------------------------------------------
# 2. x64dbg + ScyllaHide (anti-anti-debug plugin)
# ----------------------------------------------------------------------
function Install-X64dbgAndScyllaHide {
    $x64Dir = Join-Path $InstallRoot "x64dbg"
    $x64Exe = Join-Path $x64Dir "release\x64\x64dbg.exe"
    $x32Exe = Join-Path $x64Dir "release\x32\x32dbg.exe"
    $x64Plugins = Join-Path $x64Dir "release\x64\plugins"
    $x32Plugins = Join-Path $x64Dir "release\x32\plugins"

    $result = [ordered]@{
        x64dbg_installed     = $false
        x64dbg_tag           = ""
        x64dbg_exe           = ""
        x32dbg_exe           = ""
        scyllahide_installed = $false
        scyllahide_tag       = ""
        scyllahide_x64       = ""
        scyllahide_x32       = ""
        notes                = ""
    }

    # Install x64dbg
    if (-not $Force -and (Test-Path -LiteralPath $x64Exe)) {
        Write-Ok ("x64dbg already installed at " + $x64Exe)
        $result.x64dbg_installed = $true
        $result.x64dbg_exe = $x64Exe
        $result.x32dbg_exe = if (Test-Path -LiteralPath $x32Exe) { $x32Exe } else { "" }
    } else {
        try {
            Write-Info "Querying GitHub latest release for x64dbg/x64dbg..."
            $asset = Get-GitHubLatestAsset -Repo "x64dbg/x64dbg" -AssetPattern "snapshot_*.zip"
            if ($null -eq $asset) {
                $asset = Get-GitHubLatestAsset -Repo "x64dbg/x64dbg" -AssetPattern "*.zip"
            }
            if ($null -ne $asset) {
                $zipPath = Join-Path $TempDir $asset.Name
                Write-Info ("Downloading x64dbg " + $asset.Tag + " (" + $asset.Name + ")...")
                if (Invoke-SafeDownload -Uri $asset.Url -OutFile $zipPath) {
                    Expand-ZipClean -ZipPath $zipPath -DestPath $x64Dir
                    $result.x64dbg_tag = $asset.Tag
                    if (Test-Path -LiteralPath $x64Exe) {
                        $result.x64dbg_installed = $true
                        $result.x64dbg_exe = $x64Exe
                        $result.x32dbg_exe = if (Test-Path -LiteralPath $x32Exe) { $x32Exe } else { "" }
                        Write-Ok ("Installed x64dbg -> " + $x64Exe)
                    } else {
                        # Handle archives that wrap release/ under a top-level folder
                        $foundExe = Get-ChildItem -Path $x64Dir -Filter "x64dbg.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
                        if ($foundExe) {
                            $result.x64dbg_installed = $true
                            $result.x64dbg_exe = $foundExe.FullName
                            $x64Plugins = Join-Path $foundExe.DirectoryName "plugins"
                            $x32Plugins = Join-Path (Split-Path -Parent $foundExe.DirectoryName) "x32\plugins"
                            Write-Ok ("Installed x64dbg -> " + $foundExe.FullName)
                        }
                    }
                }
            } else {
                Write-Warn "Could not find a zip asset in x64dbg/x64dbg latest release."
            }
        } catch {
            $result.notes = "x64dbg install error: " + $_.Exception.Message
            Write-Warn $result.notes
        }
    }

    # Install & wire ScyllaHide
    $dp64Dest = Join-Path $x64Plugins "ScyllaHideX64DBGPlugin.dp64"
    $dp32Dest = Join-Path $x32Plugins "ScyllaHideX64DBGPlugin.dp32"

    if (-not $Force -and (Test-Path -LiteralPath $dp64Dest)) {
        Write-Ok ("ScyllaHide plugin already wired at " + $dp64Dest)
        $result.scyllahide_installed = $true
        $result.scyllahide_x64 = $dp64Dest
        $result.scyllahide_x32 = if (Test-Path -LiteralPath $dp32Dest) { $dp32Dest } else { "" }
    } elseif ($result.x64dbg_installed) {
        try {
            Write-Info "Querying GitHub latest release for x64dbg/ScyllaHide..."
            $shAsset = Get-GitHubLatestAsset -Repo "x64dbg/ScyllaHide" -AssetPattern "*.zip"
            if ($null -ne $shAsset) {
                $shZip = Join-Path $TempDir $shAsset.Name
                $shStage = Join-Path $TempDir "ScyllaHide_stage"
                if (Test-Path -LiteralPath $shStage) {
                    Remove-Item -LiteralPath $shStage -Recurse -Force -ErrorAction SilentlyContinue
                }
                Write-Info ("Downloading ScyllaHide " + $shAsset.Tag + " (" + $shAsset.Name + ")...")
                if (Invoke-SafeDownload -Uri $shAsset.Url -OutFile $shZip) {
                    Expand-ZipClean -ZipPath $shZip -DestPath $shStage
                    $result.scyllahide_tag = $shAsset.Tag

                    Ensure-Directory -Path $x64Plugins
                    Ensure-Directory -Path $x32Plugins

                    # Locate x64dbg plugin binaries inside extracted archive
                    $x64Files = @("ScyllaHideX64DBGPlugin.dp64", "HookLibraryx64.dll", "NtApiCollection.ini", "scylla_hide.ini")
                    foreach ($fName in $x64Files) {
                        $found = Get-ChildItem -Path $shStage -Filter $fName -Recurse -ErrorAction SilentlyContinue |
                            Where-Object { $_.FullName -match "x64|Release" } | Select-Object -First 1
                        if (-not $found) {
                            $found = Get-ChildItem -Path $shStage -Filter $fName -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
                        }
                        if ($found) {
                            Copy-Item -LiteralPath $found.FullName -Destination (Join-Path $x64Plugins $fName) -Force
                        }
                    }

                    $x32Files = @("ScyllaHideX64DBGPlugin.dp32", "HookLibraryx86.dll", "NtApiCollection.ini", "scylla_hide.ini")
                    foreach ($fName in $x32Files) {
                        $found = Get-ChildItem -Path $shStage -Filter $fName -Recurse -ErrorAction SilentlyContinue |
                            Where-Object { $_.FullName -match "x86|x32|Release" } | Select-Object -First 1
                        if (-not $found) {
                            $found = Get-ChildItem -Path $shStage -Filter $fName -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
                        }
                        if ($found) {
                            Copy-Item -LiteralPath $found.FullName -Destination (Join-Path $x32Plugins $fName) -Force
                        }
                    }

                    # Ensure a VMP / anti-debug friendly profile exists in scylla_hide.ini
                    $vmpProfile = @"

[StealthVM_AntiDebug]
BlockInputHook=1
DLLNormal=1
DLLStealth=0
DLLUnload=0
GetLocalTimeHook=1
GetSystemTimeHook=1
GetTickCount64Hook=1
GetTickCountHook=1
KiUserExceptionDispatcherHook=1
MalwareRunPeUnpacker=0
NtCloseHook=1
NtContinueHook=1
NtCreateThreadExHook=1
NtGetContextThreadHook=1
NtQueryInformationProcessHook=1
NtQueryObjectHook=1
NtQueryPerformanceCounterHook=1
NtQuerySystemInformationHook=1
NtQuerySystemTimeHook=1
NtSetContextThreadHook=1
NtSetDebugFilterStateHook=1
NtSetInformationProcessHook=1
NtSetInformationThreadHook=1
NtUserBlockInputHook=1
NtUserBuildHwndListHook=1
NtUserFindWindowExHook=1
NtUserQueryWindowHook=1
NtYieldExecutionHook=1
OutputDebugStringHook=1
PebBeingDebugged=1
PebHeapFlags=1
PebNtGlobalFlag=1
PebOsBuildNumber=0
PebStartupInfo=1
PreventThreadCreation=0
RemoveDebugPrivileges=1
"@
                    foreach ($pDir in @($x64Plugins, $x32Plugins)) {
                        $iniPath = Join-Path $pDir "scylla_hide.ini"
                        if (Test-Path -LiteralPath $iniPath) {
                            $iniText = Get-Content -LiteralPath $iniPath -Raw
                            if ($iniText -notmatch "\[StealthVM_AntiDebug\]") {
                                Add-Content -LiteralPath $iniPath -Value $vmpProfile -Encoding Ascii
                            }
                        } else {
                            Set-Content -LiteralPath $iniPath -Value ("[SETTINGS]`r`nCurrentProfile=StealthVM_AntiDebug`r`n" + $vmpProfile) -Encoding Ascii
                        }
                    }

                    if (Test-Path -LiteralPath $dp64Dest) {
                        $result.scyllahide_installed = $true
                        $result.scyllahide_x64 = $dp64Dest
                        $result.scyllahide_x32 = if (Test-Path -LiteralPath $dp32Dest) { $dp32Dest } else { "" }
                        Write-Ok ("Wired ScyllaHide -> " + $dp64Dest)
                    } else {
                        Write-Warn "ScyllaHide extracted, but ScyllaHideX64DBGPlugin.dp64 was not found in archive."
                    }
                }
            }
        } catch {
            $result.notes = ($result.notes + " ScyllaHide error: " + $_.Exception.Message).Trim()
            Write-Warn $result.notes
        }
    }

    return $result
}

# ----------------------------------------------------------------------
# 3. Sysinternals Suite Core (portable, zero Startup/registry footprint)
# ----------------------------------------------------------------------
function Install-SysinternalsCore {
    $sysDir = Join-Path $InstallRoot "Sysinternals"
    Ensure-Directory -Path $sysDir

    $tools = @(
        @{ Zip = "ProcessMonitor.zip";  Exe = "Procmon64.exe"  },
        @{ Zip = "ProcessExplorer.zip"; Exe = "procexp64.exe"  },
        @{ Zip = "Strings.zip";         Exe = "strings64.exe"  },
        @{ Zip = "WinObj.zip";          Exe = "Winobj64.exe"   },
        @{ Zip = "Handle.zip";          Exe = "handle64.exe"   },
        @{ Zip = "Autoruns.zip";        Exe = "autorunsc64.exe"}
    )

    $installedMap = [ordered]@{}
    $allOk = $true

    foreach ($item in $tools) {
        $destExe = Join-Path $sysDir $item.Exe
        if (-not $Force -and (Test-Path -LiteralPath $destExe)) {
            Write-Ok ("Sysinternals already present: " + $destExe)
            $installedMap[$item.Exe] = $destExe
            continue
        }

        $url = "https://download.sysinternals.com/files/" + $item.Zip
        $zipPath = Join-Path $TempDir $item.Zip
        $stageDir = Join-Path $TempDir ("sys_" + [System.IO.Path]::GetFileNameWithoutExtension($item.Zip))

        Write-Info ("Downloading Sysinternals " + $item.Exe + " (" + $item.Zip + ")...")
        if (Invoke-SafeDownload -Uri $url -OutFile $zipPath) {
            try {
                Expand-ZipClean -ZipPath $zipPath -DestPath $stageDir
                $found = Get-ChildItem -Path $stageDir -Filter $item.Exe -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($found) {
                    Copy-Item -LiteralPath $found.FullName -Destination $destExe -Force
                    $installedMap[$item.Exe] = $destExe
                    Write-Ok ("Installed " + $destExe)
                } else {
                    Write-Warn ("Archive " + $item.Zip + " did not contain " + $item.Exe)
                    $installedMap[$item.Exe] = ""
                    $allOk = $false
                }
            } catch {
                Write-Warn ("Failed extracting " + $item.Zip + ": " + $_.Exception.Message)
                $installedMap[$item.Exe] = ""
                $allOk = $false
            }
        } else {
            $installedMap[$item.Exe] = ""
            $allOk = $false
        }
    }

    return [ordered]@{
        installed = $allOk
        directory = $sysDir
        binaries  = $installedMap
        note      = "Not added to Startup or system PATH. Pass -accepteula on first CLI invocation to avoid pre-seeding HKCU\Software\Sysinternals."
    }
}

# ----------------------------------------------------------------------
# 4. Optional Python 3 + Frida (-IncludePython)
# ----------------------------------------------------------------------
function Install-PythonAndFrida {
    $pyDir = Join-Path $InstallRoot "Python3"
    $pyExe = Join-Path $pyDir "python.exe"
    $fridaExe = Join-Path $pyDir "Scripts\frida.exe"

    $result = [ordered]@{
        installed = $false
        python    = ""
        frida     = ""
        notes     = ""
    }

    if (-not $Force -and (Test-Path -LiteralPath $pyExe)) {
        Write-Ok ("Isolated Python 3 already present at " + $pyExe)
    } else {
        $pyUrl = "https://www.python.org/ftp/python/3.12.8/python-3.12.8-amd64.exe"
        $pyInstaller = Join-Path $TempDir "python-3.12.8-amd64.exe"
        Write-Info ("Downloading Python 3.12.8 x64 installer -> " + $pyDir)
        if (Invoke-SafeDownload -Uri $pyUrl -OutFile $pyInstaller) {
            $pyArgs = "/quiet InstallAllUsers=0 PrependPath=0 Include_test=0 Include_doc=0 Include_launcher=0 TargetDir=`"$pyDir`""
            $p = Start-Process -FilePath $pyInstaller -ArgumentList $pyArgs -Wait -PassThru -NoNewWindow
            if ($p.ExitCode -ne 0) {
                Write-Warn ("Python installer exited with code " + $p.ExitCode)
            }
        } else {
            $result.notes = "Failed to download Python 3 installer."
            return $result
        }
    }

    if (Test-Path -LiteralPath $pyExe) {
        $result.python = $pyExe
        Write-Info "Installing frida-tools into isolated Python environment..."
        & $pyExe -m pip install --upgrade pip frida-tools --quiet
        if (Test-Path -LiteralPath $fridaExe) {
            $result.frida = $fridaExe
            $result.installed = $true
            Write-Ok ("Installed Frida -> " + $fridaExe)
        } else {
            $result.installed = $true
            $result.notes = "Python installed; frida.exe check returned empty."
        }
    }

    return $result
}

# ----------------------------------------------------------------------
# 5. Optional KDNet Kernel Debugging Helper (-ConfigureKDNet)
# ----------------------------------------------------------------------
function Handle-KDNetSetup {
    $guidePath = Join-Path $InstallRoot "KDNet-Setup-Guide.txt"
    $guideText = @"
StealthVM KDNet Kernel Debugging Reference
==========================================
IMPORTANT STEALTH WARNING:
  Enabling kernel debugging (`bcdedit /debug on`) sets Kernel Debugger flags
  visible to user-mode & anti-debug checks (SharedUserData->KdDebuggerEnabled,
  NtQuerySystemInformation(SystemKernelDebuggerInformation)).
  KEEP KDNET DISABLED during stealth / anti-VM verification runs!

VirtualBox NAT Port Forward (already configured on Win10-LTSC-Stealth):
  Host UDP 127.0.0.1:$KDNetPort -> Guest UDP $KDNetPort
  Guest gateway (Host IP from inside NAT VM): $KDNetHostIP

To ENABLE KDNet inside the VM (Administrator PowerShell):
  bcdedit /debug on
  bcdedit /dbgsettings net hostip:$KDNetHostIP port:$KDNetPort
  (Note the generated Key=a.b.c.d printed by bcdedit, then reboot VM)

To ATTACH from Host WinDbg:
  windbg.exe -k net:port=$KDNetPort,key=<a.b.c.d>

To DISABLE KDNet and restore stealth (Administrator PowerShell):
  bcdedit /debug off
  (Reboot VM)
"@
    Set-Content -LiteralPath $guidePath -Value $guideText -Encoding UTF8

    if (-not $ConfigureKDNet) {
        $debugActive = $false
        try {
            $bcdOut = (bcdedit.exe /enum "{current}" 2>&1) -join "`n"
            if ($bcdOut -match "debug\s+Yes") {
                $debugActive = $true
            }
        } catch {
            # Non-admin or bcdedit unavailable
        }
        Write-Info ("KDNet left DISABLED (stealth clean). Reference guide saved to " + $guidePath)
        return [ordered]@{
            configured     = $false
            kernel_debug   = $debugActive
            guide_path     = $guidePath
            host_ip        = $KDNetHostIP
            port           = $KDNetPort
            note           = "Disabled by default to preserve stealth; pass -ConfigureKDNet to enable."
        }
    }

    if (-not (Test-IsAdmin)) {
        Write-Fail "-ConfigureKDNet requires an elevated Administrator shell."
        return [ordered]@{
            configured = $false
            error      = "Administrator privileges required for bcdedit."
            guide_path = $guidePath
        }
    }

    Write-Warn "Configuring KDNet kernel debugging via bcdedit (reduces stealth until disabled with 'bcdedit /debug off')!"
    & bcdedit.exe /debug on | Out-Null
    $dbgArgs = @("/dbgsettings", "net", "hostip:$KDNetHostIP", "port:$KDNetPort")
    if (-not [string]::IsNullOrWhiteSpace($KDNetKey)) {
        $dbgArgs += "key:$KDNetKey"
    }
    $outLines = (& bcdedit.exe @dbgArgs 2>&1) -join "`n"
    $parsedKey = $KDNetKey
    if ($outLines -match "Key=([A-Za-z0-9\.]+)") {
        $parsedKey = $Matches[1]
    }

    Write-Ok ("KDNet configured! Reboot VM to activate.")
    if (-not [string]::IsNullOrWhiteSpace($parsedKey)) {
        Write-Ok ("Host WinDbg attach command: windbg.exe -k net:port=" + $KDNetPort + ",key=" + $parsedKey)
    }
    Write-Info "To restore stealth later: bcdedit /debug off && shutdown /r /t 0"

    return [ordered]@{
        configured      = $true
        kernel_debug    = $true
        host_ip         = $KDNetHostIP
        port            = $KDNetPort
        key             = $parsedKey
        host_attach_cmd = if ($parsedKey) { "windbg.exe -k net:port=$KDNetPort,key=$parsedKey" } else { "" }
        disable_cmd     = "bcdedit /debug off"
        guide_path      = $guidePath
        reboot_required = $true
    }
}

# ----------------------------------------------------------------------
# Main Entrypoint
# ----------------------------------------------------------------------
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  StealthVM Inside-Guest Debugging & RE Tools Installer" -ForegroundColor Cyan
Write-Host "  Install Root : $InstallRoot" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

Ensure-Directory -Path $InstallRoot
Ensure-Directory -Path $TempDir

$manifest = [ordered]@{
    installed_at_utc = (Get-Date).ToUniversalTime().ToString("o")
    install_root     = $InstallRoot
    is_admin         = (Test-IsAdmin)
    stealth_note     = "No tools added to Startup, Scheduled Tasks, Services, or system PATH."
    components       = [ordered]@{}
}

if (-not $SkipWinDbg) {
    $manifest.components["windbg"] = Install-DebuggingTools
} else {
    Write-Info "Skipping Debugging Tools for Windows (-SkipWinDbg)."
}

if (-not $SkipX64dbg) {
    $manifest.components["x64dbg_scyllahide"] = Install-X64dbgAndScyllaHide
} else {
    Write-Info "Skipping x64dbg + ScyllaHide (-SkipX64dbg)."
}

if (-not $SkipSysinternals) {
    $manifest.components["sysinternals"] = Install-SysinternalsCore
} else {
    Write-Info "Skipping Sysinternals Suite core (-SkipSysinternals)."
}

if ($IncludePython) {
    $manifest.components["python_frida"] = Install-PythonAndFrida
} else {
    Write-Info "Skipping optional Python 3 / Frida (pass -IncludePython to install)."
}

$manifest.components["kdnet"] = Handle-KDNetSetup

# Clean up temporary downloaded archives
Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue

$manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
Write-Ok ("Installation manifest written to " + $ManifestPath)
Write-Host "Done." -ForegroundColor Green
