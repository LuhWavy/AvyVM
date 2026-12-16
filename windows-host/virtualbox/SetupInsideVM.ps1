#Requires -Version 5.1
<#
.SYNOPSIS
    Automated Inside-VM Provisioning Script for Win10-LTSC-Stealth.
    Executed automatically during Windows 10 IoT Enterprise LTSC 2021 FirstLogonCommands
    from the attached oem-autounattend.iso (\Payload\SetupInsideVM.ps1).

.DESCRIPTION
    Performs the following idempotent setup steps inside the freshly installed guest VM:
      1. Creates C:\Tools\StealthVM and logs all output to C:\Tools\StealthVM\setup-transcript.log.
      2. Copies guest-hardening\, vm-audit.exe, Run-VMAudit.ps1, vm_ed25519.pub, and optional
         Install-DebugTools.ps1 from the payload DVD into C:\Tools\StealthVM\.
      3. Installs and starts OpenSSH Server (offline-first from bundled OpenSSH-Win64.zip,
         with online fallback to Windows Capability OpenSSH.Server~~~~0.0.1.0).
      4. Configures key-based Admin authentication (C:\ProgramData\ssh\administrators_authorized_keys
         with strict SYSTEM/Administrators ACLs), opens Firewall TCP 22, TCP 5005 (WinDbg dbgsrv),
         and UDP 50000 (KDNET), and sets network profiles to Private.
      5. Runs C:\Tools\StealthVM\guest-hardening\Harden-GuestVM.ps1 -Apply -Profile Laptop
         (which also executes OptimizeWin10.psm1).
      6. Runs C:\Tools\StealthVM\vm-audit.exe --json and saves C:\Tools\StealthVM\audit-initial.json.
      7. Verifies sshd is running and writes C:\Tools\StealthVM\SETUP_COMPLETE.txt.
#>

[CmdletBinding()]
param(
    [string]$TargetDir = 'C:\Tools\StealthVM',
    [string]$Profile = 'Laptop',
    [switch]$SkipHardening
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

# Ensure target directory exists and begin logging immediately
if (-not (Test-Path -LiteralPath $TargetDir)) {
    New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
}

$logFile = Join-Path $TargetDir 'setup-transcript.log'
try { Start-Transcript -Path $logFile -Append | Out-Null } catch {}

function Write-Step {
    param([string]$Message)
    $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    Write-Output "[$ts] [SetupInsideVM] $Message"
}

Write-Step "Starting inside-VM provisioning on $env:COMPUTERNAME as $env:USERNAME"

# 1. Locate Payload directory
$payloadDir = $PSScriptRoot
if (-not $payloadDir -or -not (Test-Path -LiteralPath (Join-Path $payloadDir 'vm_ed25519.pub'))) {
    foreach ($letter in @('D','E','F','G','H','I','J','K','L')) {
        $cand = "${letter}:\Payload"
        if (Test-Path -LiteralPath (Join-Path $cand 'SetupInsideVM.ps1')) {
            $payloadDir = $cand
            break
        }
    }
}
Write-Step "Resolved Payload directory: $payloadDir"

# Set ExecutionPolicy so subsequent SSH commands run PowerShell scripts seamlessly
try {
    Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope LocalMachine -Force -ErrorAction SilentlyContinue
} catch {}

# Ensure network profiles are Private (non-blocking)
try {
    Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object {
        Set-NetConnectionProfile -InterfaceIndex $_.InterfaceIndex -NetworkCategory Private -ErrorAction SilentlyContinue
    }
} catch {}

# 2. Copy payload artifacts into C:\Tools\StealthVM\
Write-Step "Copying payload tools to $TargetDir..."
$itemsToCopy = @(
    'guest-hardening',
    'vm-audit.exe',
    'Run-VMAudit.ps1',
    'vm_ed25519.pub',
    'Install-DebugTools.ps1',
    'SetupInsideVM.ps1'
)
foreach ($item in $itemsToCopy) {
    $src = Join-Path $payloadDir $item
    if (Test-Path -LiteralPath $src) {
        $dst = Join-Path $TargetDir $item
        if (Test-Path -LiteralPath $src -PathType Container) {
            if (Test-Path -LiteralPath $dst) {
                Remove-Item -LiteralPath $dst -Recurse -Force -ErrorAction SilentlyContinue
            }
            Copy-Item -LiteralPath $src -Destination $dst -Recurse -Force
        }
        else {
            Copy-Item -LiteralPath $src -Destination $dst -Force
        }
        Write-Step "  Copied $item"
    }
    else {
        Write-Step "  Optional item not present in payload: $item"
    }
}

# 3. Install OpenSSH Server (Offline-first from OpenSSH-Win64.zip, fallback to Windows Capability)
Write-Step "Installing OpenSSH Server..."
$sshdInstalled = $false
$existingSshd = Get-Service -Name sshd -ErrorAction SilentlyContinue
if ($null -ne $existingSshd) {
    Write-Step "  sshd service already installed (Status=$($existingSshd.Status))."
    $sshdInstalled = $true
}

$zipSrc = Join-Path $payloadDir 'OpenSSH-Win64.zip'
$openSshDest = 'C:\Program Files\OpenSSH'

if (-not $sshdInstalled -and (Test-Path -LiteralPath $zipSrc)) {
    try {
        Write-Step "  Extracting offline OpenSSH-Win64.zip to $openSshDest..."
        $tmpExtract = Join-Path $env:TEMP 'OpenSSH-Extract'
        if (Test-Path -LiteralPath $tmpExtract) {
            Remove-Item -LiteralPath $tmpExtract -Recurse -Force -ErrorAction SilentlyContinue
        }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($zipSrc, $tmpExtract)

        $innerDir = Join-Path $tmpExtract 'OpenSSH-Win64'
        $sourceRoot = if (Test-Path -LiteralPath $innerDir) { $innerDir } else { $tmpExtract }

        if (Test-Path -LiteralPath $openSshDest) {
            Remove-Item -LiteralPath $openSshDest -Recurse -Force -ErrorAction SilentlyContinue
        }
        New-Item -ItemType Directory -Path $openSshDest -Force | Out-Null
        Copy-Item -Path (Join-Path $sourceRoot '*') -Destination $openSshDest -Recurse -Force

        # Add OpenSSH to Machine PATH
        $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        if ($machinePath -notlike "*$openSshDest*") {
            [Environment]::SetEnvironmentVariable('Path', "$machinePath;$openSshDest", 'Machine')
            $env:Path = "$env:Path;$openSshDest"
        }

        $installScript = Join-Path $openSshDest 'install-sshd.ps1'
        if (Test-Path -LiteralPath $installScript) {
            Write-Step "  Running install-sshd.ps1..."
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installScript
            if ($null -ne (Get-Service -Name sshd -ErrorAction SilentlyContinue)) {
                $sshdInstalled = $true
                Write-Step "  Offline Win32-OpenSSH installed successfully."
            }
        }
        Remove-Item -LiteralPath $tmpExtract -Recurse -Force -ErrorAction SilentlyContinue
    }
    catch {
        Write-Step "  Offline OpenSSH install failed: $($_.Exception.Message)"
    }
}

if (-not $sshdInstalled) {
    try {
        Write-Step "  Falling back to Add-WindowsCapability OpenSSH.Server~~~~0.0.1.0..."
        Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' -ErrorAction Stop | Out-Null
        if ($null -ne (Get-Service -Name sshd -ErrorAction SilentlyContinue)) {
            $sshdInstalled = $true
            Write-Step "  Windows Capability OpenSSH.Server installed successfully."
        }
    }
    catch {
        Write-Step "  Windows Capability OpenSSH install failed: $($_.Exception.Message)"
    }
}

# 4. Configure OpenSSH Server, Authorized Keys & Firewall
if ($sshdInstalled) {
    Write-Step "Configuring sshd service, authorized keys, and firewall rules..."
    $sshDataDir = 'C:\ProgramData\ssh'
    if (-not (Test-Path -LiteralPath $sshDataDir)) {
        New-Item -ItemType Directory -Path $sshDataDir -Force | Out-Null
    }

    # Start sshd once so it generates host keys and default sshd_config
    try {
        Set-Service -Name sshd -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service -Name sshd -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 3
    }
    catch {
        Write-Step "  Initial Start-Service sshd warning: $($_.Exception.Message)"
    }

    # Ensure sshd_config allows PubkeyAuthentication + PasswordAuthentication + admin keys
    $sshdConfig = Join-Path $sshDataDir 'sshd_config'
    if (Test-Path -LiteralPath $sshdConfig) {
        $cfg = Get-Content -LiteralPath $sshdConfig -Raw
        $cfg = $cfg -replace '(?m)^#?\s*PubkeyAuthentication\s+.*$', 'PubkeyAuthentication yes'
        $cfg = $cfg -replace '(?m)^#?\s*PasswordAuthentication\s+.*$', 'PasswordAuthentication yes'
        [System.IO.File]::WriteAllText($sshdConfig, $cfg, (New-Object System.Text.UTF8Encoding($false)))
    }

    # Install host public key into administrators_authorized_keys AND user .ssh\authorized_keys
    $pubKeyFile = Join-Path $TargetDir 'vm_ed25519.pub'
    if (Test-Path -LiteralPath $pubKeyFile) {
        $pubKeyContent = (Get-Content -LiteralPath $pubKeyFile -Raw).Trim() + "`n"
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)

        $adminAuthKeys = Join-Path $sshDataDir 'administrators_authorized_keys'
        [System.IO.File]::WriteAllText($adminAuthKeys, $pubKeyContent, $utf8NoBom)

        # CRITICAL for Windows OpenSSH admin pubkey auth: remove inheritance, grant ONLY Administrators & SYSTEM
        & icacls.exe $adminAuthKeys /inheritance:r /grant "*S-1-5-32-544:F" /grant "*S-1-5-18:F" | Out-Null

        # Also place in current user profile .ssh\authorized_keys
        $userSshDir = Join-Path $env:USERPROFILE '.ssh'
        if (-not (Test-Path -LiteralPath $userSshDir)) {
            New-Item -ItemType Directory -Path $userSshDir -Force | Out-Null
        }
        $userAuthKeys = Join-Path $userSshDir 'authorized_keys'
        [System.IO.File]::WriteAllText($userAuthKeys, $pubKeyContent, $utf8NoBom)
        Write-Step "  Installed SSH public key and applied strict ACLs."
    }
    else {
        Write-Step "  WARNING: vm_ed25519.pub not found in $TargetDir!"
    }

    # Firewall rules (Profile Any so NAT works regardless of Public/Private classification)
    $fwRules = @(
        @{ Name = 'OpenSSH-Server-In-TCP'; Display = 'OpenSSH Server (sshd)'; Proto = 'TCP'; Port = 22 },
        @{ Name = 'StealthVM-WinDbg-Srv-TCP'; Display = 'WinDbg Process Server (dbgsrv)'; Proto = 'TCP'; Port = 5005 },
        @{ Name = 'StealthVM-KDNET-UDP'; Display = 'Kernel Debugging KDNET'; Proto = 'UDP'; Port = 50000 }
    )
    foreach ($r in $fwRules) {
        try {
            $existing = Get-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue
            if ($null -eq $existing) {
                New-NetFirewallRule -Name $r.Name -DisplayName $r.Display -Enabled True `
                    -Direction Inbound -Protocol $r.Proto -Action Allow -LocalPort $r.Port -Profile Any | Out-Null
            }
            else {
                Set-NetFirewallRule -Name $r.Name -Enabled True -Profile Any | Out-Null
            }
        }
        catch {
            Write-Step "  Firewall rule $($r.Name) warning: $($_.Exception.Message)"
        }
    }

    # Restart sshd to pick up config and keys
    try {
        Restart-Service -Name sshd -Force -ErrorAction Stop
        $svc = Get-Service -Name sshd
        Write-Step "  sshd restarted successfully (Status=$($svc.Status))."
    }
    catch {
        Write-Step "  Restart-Service sshd error: $($_.Exception.Message)"
    }
}

# 5. Run Guest Hardening & Windows 10 Optimization Suite
$hardenScript = Join-Path $TargetDir 'guest-hardening\Harden-GuestVM.ps1'
$hardenReport = Join-Path $TargetDir 'harden-report.json'
if (-not $SkipHardening -and (Test-Path -LiteralPath $hardenScript)) {
    Write-Step "Running Harden-GuestVM.ps1 -Apply -Profile $Profile..."
    try {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $hardenScript -Apply -Profile $Profile -ReportPath $hardenReport
        Write-Step "  Harden-GuestVM.ps1 exited with code $LASTEXITCODE"
    }
    catch {
        Write-Step "  Harden-GuestVM.ps1 error: $($_.Exception.Message)"
    }
}
else {
    Write-Step "Skipping Harden-GuestVM.ps1 (SkipHardening=$SkipHardening, Exists=$(Test-Path -LiteralPath $hardenScript))."
}

# Re-verify sshd is running after hardening
try {
    $svc = Get-Service -Name sshd -ErrorAction SilentlyContinue
    if ($null -ne $svc -and $svc.Status -ne 'Running') {
        Start-Service -Name sshd -ErrorAction SilentlyContinue
    }
    Write-Step "Post-hardening sshd status: $((Get-Service -Name sshd -ErrorAction SilentlyContinue).Status)"
} catch {}

# 6. Run AvyVM full malware-lab suite provisioner if bundled in payload
$avyToolsScript = Join-Path $payloadDir 'Install-AvyVMTools.ps1'
if (Test-Path -LiteralPath $avyToolsScript) {
    Write-Step "Running Install-AvyVMTools.ps1 (deskbridge, AVYHOOK, AvyWiperShield, benchmarks)..."
    try {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $avyToolsScript -PayloadDir $payloadDir
        Write-Step "  Install-AvyVMTools.ps1 exited with code $LASTEXITCODE"
    }
    catch {
        Write-Step "  Install-AvyVMTools.ps1 error: $($_.Exception.Message)"
    }
}

# 7. Run initial vm-audit.exe --json baseline
$auditExe = Join-Path $TargetDir 'vm-audit.exe'
$auditOut = Join-Path $TargetDir 'audit-initial.json'
if (Test-Path -LiteralPath $auditExe) {
    Write-Step "Running initial vm-audit.exe --json..."
    try {
        $jsonOut = & $auditExe --json 2>&1 | Out-String
        [System.IO.File]::WriteAllText($auditOut, $jsonOut, (New-Object System.Text.UTF8Encoding($false)))
        Write-Step "  Saved initial audit to $auditOut ($($jsonOut.Length) chars)."
    }
    catch {
        Write-Step "  vm-audit.exe error: $($_.Exception.Message)"
    }
}

# 8. Write completion marker
$markerPath = Join-Path $TargetDir 'SETUP_COMPLETE.txt'
$markerText = @"
STATUS=COMPLETE
TIMESTAMP=$(Get-Date -Format 'o')
COMPUTERNAME=$env:COMPUTERNAME
USERNAME=$env:USERNAME
SSHD_STATUS=$((Get-Service -Name sshd -ErrorAction SilentlyContinue).Status)
PROFILE=$Profile
"@
[System.IO.File]::WriteAllText($markerPath, $markerText, (New-Object System.Text.UTF8Encoding($false)))
Write-Step "Wrote completion marker: $markerPath"

try { Stop-Transcript | Out-Null } catch {}
exit 0
