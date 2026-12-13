<#
.SYNOPSIS
    Builds vm-audit.exe (x64 C++20) using Visual Studio Build Tools 2022 (MSVC + CMake + Ninja).
.DESCRIPTION
    Windows PowerShell 5.1 compatible build script. Locates vcvars64.bat, configures CMake with
    Ninja in Release mode, and compiles verification\build\vm-audit.exe with /W4 /WX /std:c++20.
#>
[CmdletBinding()]
param(
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BuildDir  = Join-Path $ScriptDir 'build'
$OutExe    = Join-Path $BuildDir 'vm-audit.exe'

function Find-VcVars64 {
    $candidates = @(
        'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat',
        'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat',
        'C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat',
        'C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat'
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) {
            return $c
        }
    }

    $vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $installPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($installPath) {
            $found = Join-Path $installPath 'VC\Auxiliary\Build\vcvars64.bat'
            if (Test-Path -LiteralPath $found) {
                return $found
            }
        }
    }
    return $null
}

$VcVars = Find-VcVars64
if (-not $VcVars) {
    Write-Error "Could not locate Visual Studio 2022 vcvars64.bat. Install Visual Studio Build Tools 2022 with C++ Desktop workload."
    exit 1
}

if ($Clean -and (Test-Path -LiteralPath $BuildDir)) {
    Write-Host "[build.ps1] Cleaning $BuildDir..."
    Remove-Item -LiteralPath $BuildDir -Recurse -Force
}

if (-not (Test-Path -LiteralPath $BuildDir)) {
    New-Item -ItemType Directory -Path $BuildDir | Out-Null
}

# Locate CMake and Ninja bundled with VS Build Tools if not on PATH
$VsRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $VcVars)))
$VsCmakeDir = Join-Path $VsRoot 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin'
$VsNinjaDir = Join-Path $VsRoot 'Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja'

$ExtraPath = ''
if (Test-Path -LiteralPath $VsCmakeDir) {
    $ExtraPath = "$VsCmakeDir;$ExtraPath"
}
if (Test-Path -LiteralPath $VsNinjaDir) {
    $ExtraPath = "$VsNinjaDir;$ExtraPath"
}

Write-Host "[build.ps1] Using toolchain: $VcVars"
Write-Host "[build.ps1] Configuring & building x64 Release (Ninja, MSVC /W4 /WX /std:c++20)..."

$CmdScript = "set `"PATH=$ExtraPath%PATH%`" && call `"$VcVars`" >nul && cmake -S `"$ScriptDir`" -B `"$BuildDir`" -G Ninja -DCMAKE_BUILD_TYPE=Release && cmake --build `"$BuildDir`" --verbose"
& cmd.exe /d /s /c $CmdScript
$BuildExit = $LASTEXITCODE

if ($BuildExit -ne 0) {
    Write-Error "[build.ps1] Build failed with exit code $BuildExit."
    exit $BuildExit
}

if (-not (Test-Path -LiteralPath $OutExe)) {
    Write-Error "[build.ps1] Build reported success but '$OutExe' was not found."
    exit 1
}

$FileInfo = Get-Item -LiteralPath $OutExe
Write-Host ("[build.ps1] SUCCESS: Built {0} ({1:N0} bytes)" -f $FileInfo.FullName, $FileInfo.Length) -ForegroundColor Green
exit 0
