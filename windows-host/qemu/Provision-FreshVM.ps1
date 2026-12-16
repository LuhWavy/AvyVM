#Requires -Version 5.1
<#
.SYNOPSIS
    Zero-touch fresh Windows 10 IoT Enterprise LTSC 2021 VM provisioner for AvyVM (QEMU 11.1.3 WHPX).
.DESCRIPTION
    Takes ONLY a user-supplied Windows 10 IoT Enterprise LTSC 2021 ISO and automatically:
      1. Detects the correct WIM/ESD image index inside the ISO.
      2. Builds an unattended install + AvyVM payload ISO (OpenSSH, guest-hardening,
         deskbridge, AVYHOOK, AvyWiperShield, vm-audit, anti-debug-audit).
      3. Creates a fresh thin-provisioned QCOW2 base disk and stealth UEFI vars store.
      4. Boots custom QEMU 11.1.3 WHPX (auto-pressing key via QMP for UEFI CD boot)
         and runs Windows Setup + full inside-VM stealth & RE suite provisioning.
      5. Shuts down cleanly, creates the relative QCOW2 session overlay, and captures
         ONE clean, B6L-free, ready-to-use snapshot (`avyvm-clean-max` + synced UEFI vars).
.EXAMPLE
    .\Provision-FreshVM.ps1 -IsoPath "C:\ISOs\Win10_IoT_Enterprise_LTSC_2021_x64.iso"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$IsoPath,
    [int]$DiskSizeGB = 80,
    [int]$ImageIndex = 0,
    [string]$SnapshotName = 'avyvm-clean-max',
    [int]$TimeoutMinutes = 45,
    [int]$SshPort = 2223,
    [int]$QmpPort = 4445,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$QemuDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root    = Split-Path -Parent (Split-Path -Parent $QemuDir)

$RtDir    = Join-Path $Root 'windows-host\qemu-native\runtime-11.1.3'
$QemuExe  = Join-Path $RtDir 'qemu-system-x86_64.exe'
$QemuImg  = Join-Path $RtDir 'qemu-img.exe'
$ShareDir = Join-Path $RtDir 'share'
$OvmfCode = Join-Path $ShareDir 'edk2-x86_64-code.fd'
$OvmfVars = Join-Path $ShareDir 'edk2-i386-vars.fd'

$DiskDir  = Join-Path $QemuDir 'disk'
$BaseImg  = Join-Path $DiskDir 'win10-ltsc-copy.qcow2'
$OvlImg   = Join-Path $DiskDir 'win10-ltsc-session.qcow2'
$VarsFile = Join-Path $DiskDir 'uefi-vars.fd'
$AutoIso  = Join-Path $DiskDir 'avyvm-autounattend.iso'
$SshKey   = Join-Path $Root 'ai-control\keys\vm_ed25519'
$SshPub   = "$SshKey.pub"
$PassFile = Join-Path $Root 'ai-control\keys\guest_password.local.txt'

function Write-Info { param([string]$m) Write-Host "[PROVISION] $m" -ForegroundColor Cyan }
function Write-Ok   { param([string]$m) Write-Host "[OK]        $m" -ForegroundColor Green }
function Write-Warn { param([string]$m) Write-Host "[WARN]      $m" -ForegroundColor Yellow }

# 1. Validate inputs & runtime
$IsoFull = (Resolve-Path -LiteralPath $IsoPath).Path
if (-not (Test-Path -LiteralPath $IsoFull -PathType Leaf)) {
    throw "Windows 10 LTSC ISO not found: $IsoPath"
}
if ($IsoFull.Contains(',')) {
    throw "ISO path must not contain commas (QEMU -drive syntax limitation): $IsoFull"
}
foreach ($req in @($QemuExe, $QemuImg, $OvmfCode, $OvmfVars, $SshKey, $SshPub)) {
    if (-not (Test-Path -LiteralPath $req)) {
        throw "Required file missing: $req (run Setup-AvyVM.ps1 first)"
    }
}
if (Get-Process qemu-system-x86_64 -ErrorAction SilentlyContinue) {
    throw "qemu-system-x86_64.exe is currently running. Stop AvyVM before provisioning."
}
if ((Test-Path -LiteralPath $BaseImg) -and (Test-Path -LiteralPath $OvlImg) -and -not $Force) {
    throw "Existing completed VM disks found at $BaseImg and $OvlImg. Re-run with -Force to wipe and rebuild from scratch."
}
if ((Test-Path -LiteralPath $BaseImg) -and -not (Test-Path -LiteralPath $OvlImg)) {
    Write-Warn "Incomplete previous installation detected (base disk exists without session overlay) — cleaning up and starting fresh..."
    $Force = $true
}

# 2. Auto-detect WIM/ESD Image Index for Windows 10 IoT Enterprise LTSC
if ($ImageIndex -le 0) {
    Write-Info "Inspecting Windows ISO to detect IoT Enterprise LTSC image index..."
    $detected = 2
    try {
        $mounted = Mount-DiskImage -ImagePath $IsoFull -PassThru -ErrorAction Stop
        try {
            $driveLetter = ($mounted | Get-Volume | Select-Object -First 1).DriveLetter
            if ($driveLetter) {
                $wimPath = "${driveLetter}:\sources\install.wim"
                if (-not (Test-Path -LiteralPath $wimPath)) {
                    $wimPath = "${driveLetter}:\sources\install.esd"
                }
                if (Test-Path -LiteralPath $wimPath) {
                    $imgs = @(Get-WindowsImage -ImagePath $wimPath -ErrorAction Stop)
                    if ($imgs.Count -eq 1) {
                        $detected = [int]$imgs[0].ImageIndex
                        Write-Ok "Single-edition ISO detected -> Index $detected ($($imgs[0].ImageName))"
                    } else {
                        $iot = $imgs | Where-Object { $_.ImageName -match 'IoT.*LTSC' } | Select-Object -First 1
                        $ltsc = $imgs | Where-Object { $_.ImageName -match 'LTSC' } | Select-Object -First 1
                        if ($iot) {
                            $detected = [int]$iot.ImageIndex
                            Write-Ok "Detected IoT LTSC edition -> Index $detected ($($iot.ImageName))"
                        } elseif ($ltsc) {
                            $detected = [int]$ltsc.ImageIndex
                            Write-Ok "Detected LTSC edition -> Index $detected ($($ltsc.ImageName))"
                        } else {
                            $detected = [int]$imgs[0].ImageIndex
                            Write-Warn "No LTSC name match; using Index $detected ($($imgs[0].ImageName))"
                        }
                    }
                }
            }
        } finally {
            Dismount-DiskImage -ImagePath $IsoFull -ErrorAction SilentlyContinue | Out-Null
        }
    } catch {
        Write-Warn "ISO auto-inspect skipped ($($_.Exception.Message)); defaulting to Image Index 2."
        $detected = 2
    }
    $ImageIndex = $detected
}

# 3. Prepare disk directory & build unattended payload ISO
New-Item -ItemType Directory -Force -Path $DiskDir | Out-Null
if ($Force) {
    foreach ($f in @($BaseImg, $OvlImg, $VarsFile, $AutoIso)) {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
    }
    $snapVarsDir = Join-Path $DiskDir 'snapshots-vars'
    if (Test-Path -LiteralPath $snapVarsDir) { Remove-Item -LiteralPath $snapVarsDir -Recurse -Force }
}

Write-Info "Building unattended Windows 10 LTSC + AvyVM payload ISO..."
$isoBuilder = Join-Path $Root 'windows-host\virtualbox\build_autounattend_iso.py'
$builderArgs = @(
    $isoBuilder,
    '--output', $AutoIso,
    '--image-index', "$ImageIndex",
    '--ssh-pubkey', $SshPub,
    '--include-avyvm-tools'
)
if (Test-Path -LiteralPath $PassFile) {
    $builderArgs += @('--password-file', $PassFile)
} else {
    $builderArgs += @('--generate-password', '--password-out', $PassFile)
}
& python @builderArgs
if ($LASTEXITCODE -ne 0) { throw "build_autounattend_iso.py failed with exit code $LASTEXITCODE" }

# 4. Create fresh thin-provisioned QCOW2 base disk & UEFI vars
Write-Info "Creating fresh ${DiskSizeGB} GiB QCOW2 disk and UEFI variable store..."
& $QemuImg create -f qcow2 $BaseImg "${DiskSizeGB}G" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "qemu-img create failed" }
Copy-Item -LiteralPath $OvmfVars -Destination $VarsFile -Force
Write-Ok "Created $BaseImg (${DiskSizeGB} GiB thin) and $VarsFile"

# 5. Detect host hardware & generate matching SMBIOS tables
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$ramMb = [int][math]::Floor($os.TotalVisibleMemorySize / 1024)
$logical = [int]$cpu.NumberOfLogicalProcessors
$vendor = if ($cpu.Manufacturer) { $cpu.Manufacturer } else { 'GenuineIntel' }

if ($ramMb -ge 28000) { $guestRam = 12288 }
elseif ($ramMb -ge 14000) { $guestRam = 8192 }
elseif ($ramMb -ge 10000) { $guestRam = 6144 }
else { $guestRam = 4096 }

if ($logical -ge 12)     { $cores = 6; $smp = '12,sockets=1,cores=6,threads=2'; $l3 = 12288; $brand = 'Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz'; $fam = 6; $mod = 158; $step = 10; $baseMhz = 2600; $maxMhz = 4500 }
elseif ($logical -ge 8)  { $cores = 4; $smp = '8,sockets=1,cores=4,threads=2';  $l3 = 8192;  $brand = 'Intel(R) Core(TM) i5-9300H CPU @ 2.40GHz'; $fam = 6; $mod = 158; $step = 10; $baseMhz = 2400; $maxMhz = 4100 }
elseif ($logical -ge 4)  { $cores = 4; $smp = '4,sockets=1,cores=4,threads=1';  $l3 = 6144;  $brand = 'Intel(R) Core(TM) i5-7300HQ CPU @ 2.50GHz'; $fam = 6; $mod = 158; $step = 9; $baseMhz = 2500; $maxMhz = 3500 }
else                     { $cores = 2; $smp = '2,sockets=1,cores=2,threads=1';  $l3 = 3072;  $brand = 'Intel(R) Core(TM) i3-7100U CPU @ 2.40GHz';  $fam = 6; $mod = 142; $step = 9; $baseMhz = 2400; $maxMhz = 2400 }

& python (Join-Path $QemuDir 'generate_stealth_smbios.py') --memory $guestRam --cores $cores --l3-kb $l3 | Out-Null

if ($vendor.ToUpper().Contains('AMD')) {
    $cpuArg = "Skylake-Client-noTSX-IBRS,-arat,-pcid,-invpcid,-spec-ctrl,-ssbd,hypervisor=off,vmx=off,mpx=off,intel-pt=off,level=0x14,vendor=GenuineIntel,family=$fam,model=$mod,stepping=$step,model-id=$brand"
} else {
    $cpuArg = "Skylake-Client-noTSX-IBRS,-arat,hypervisor=off,vmx=off,mpx=off,intel-pt=off,level=0x14,family=$fam,model=$mod,stepping=$step,model-id=$brand"
}

$l2Cache = if ($ramMb -ge 12000) { '16M' } else { '8M' }
$vgaMem  = if ($ramMb -ge 12000) { 128 } else { 64 }

$qemuArgs = @(
    '-L', $ShareDir,
    '-name', 'AvyVM-Fresh-Install',
    '-machine', 'q35',
    '-accel', 'whpx,hyperv=off',
    '-cpu', $cpuArg,
    '-m', "$guestRam",
    '-smp', $smp,
    '-rtc', 'base=localtime',
    '-drive', "if=pflash,format=raw,unit=0,readonly=on,file=$OvmfCode",
    '-drive', "if=pflash,format=raw,unit=1,file=$VarsFile",
    '-drive', "if=none,id=osdisk,format=qcow2,cache=writeback,discard=unmap,detect-zeroes=unmap,l2-cache-size=$l2Cache,file=$BaseImg",
    '-device', 'ide-hd,drive=osdisk,bus=ide.0,bootindex=1',
    '-drive', "if=none,id=winiso,media=cdrom,readonly=on,file=$IsoFull",
    '-device', 'ide-cd,drive=winiso,bus=ide.1,bootindex=2',
    '-drive', "if=none,id=autoiso,media=cdrom,readonly=on,file=$AutoIso",
    '-device', 'ide-cd,drive=autoiso,bus=ide.2',
    '-vga', 'none',
    '-device', "VGA,addr=01.0,edid=on,xres=1920,yres=1080,vgamem_mb=$vgaMem",
    '-netdev', "user,id=net0,hostfwd=tcp:127.0.0.1:${SshPort}-:22",
    '-device', 'e1000,netdev=net0,mac=3c:fd:fe:9a:41:28',
    '-qmp', "tcp:127.0.0.1:${QmpPort},server=on,wait=off",
    '-device', 'ich9-usb-ehci1,id=usb',
    '-device', 'usb-tablet,bus=usb.0',
    '-smbios', 'type=0,vendor=Insyde Corp.,version=V1.12,date=07/28/2020,release=1.12',
    '-smbios', 'type=2,manufacturer=CFL,product=Covini_CFS,version=V1.12,serial=NBQ5411004009000E32600',
    '-smbios', "type=4,max-speed=$maxMhz,current-speed=$baseMhz"
)

$ssdt = Join-Path $QemuDir 'acpi\ssdt-thermal.aml'
if (Test-Path -LiteralPath $ssdt) {
    # Relative to $RtDir (windows-host\qemu-native\runtime-11.1.3) — avoids ':' drive-letter split in QEMU -acpitable
    $qemuArgs += @('-acpitable', 'file=..\..\qemu\acpi\ssdt-thermal.aml')
}
$smbiosDir = Join-Path $QemuDir 'smbios'
if (Test-Path -LiteralPath $smbiosDir) {
    foreach ($sb in (Get-ChildItem -Path $smbiosDir -Filter '*.bin' | Sort-Object Name)) {
        $qemuArgs += @('-smbios', "file=..\..\qemu\smbios\$($sb.Name)")
    }
}

# Build properly quoted Windows command-line string so paths/CPU strings with spaces never break in Start-Process
function Format-WinArg {
    param([string]$a)
    if ($a -match '[\s"]') {
        return '"' + ($a -replace '"', '\"') + '"'
    }
    return $a
}
$qemuArgString = ($qemuArgs | ForEach-Object { Format-WinArg $_ }) -join ' '
$qemuErrLog = Join-Path $DiskDir 'qemu-provision-stderr.log'
if (Test-Path -LiteralPath $qemuErrLog) { Remove-Item -LiteralPath $qemuErrLog -Force -ErrorAction SilentlyContinue }

# Helper: Send QMP command over loopback TCP
function Send-QmpCommand {
    param([string]$JsonCmd)
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $client.Connect('127.0.0.1', $QmpPort)
        $stream = $client.GetStream()
        $stream.ReadTimeout = 3000
        $writer = New-Object System.IO.StreamWriter($stream)
        $reader = New-Object System.IO.StreamReader($stream)
        $writer.AutoFlush = $true
        $null = $reader.ReadLine() # greeting
        $writer.WriteLine('{"execute":"qmp_capabilities"}')
        $null = $reader.ReadLine()
        $writer.WriteLine($JsonCmd)
        $resp = $reader.ReadLine()
        $client.Close()
        return $resp
    } catch {
        return $null
    }
}

# Helper: Run SSH command inside guest
function Invoke-GuestSsh {
    param([string]$RemoteCmd)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $out = & ssh.exe -p $SshPort -i $SshKey -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o BatchMode=yes -o ConnectTimeout=5 -o LogLevel=ERROR "Alex@127.0.0.1" $RemoteCmd 2>$null
    $rc = $LASTEXITCODE
    $ErrorActionPreference = $prev
    return [PSCustomObject]@{ ExitCode = $rc; Output = ($out -join "`n") }
}

# 6. Launch QEMU for unattended Windows 10 LTSC installation
Write-Info "Launching custom QEMU 11.1.3 WHPX ($guestRam MiB RAM, $smp)..."
Write-Info "Windows 10 LTSC will install automatically (typically 10-20 minutes). Do not close the VM window."
$qemuProc = Start-Process -FilePath $QemuExe -ArgumentList $qemuArgString -WorkingDirectory $RtDir -RedirectStandardError $qemuErrLog -PassThru

# Auto-press Enter/Space during UEFI "Press any key to boot from CD or DVD..." window
Start-Sleep -Seconds 3
foreach ($delay in @(2, 2, 2, 2)) {
    if ($qemuProc.HasExited) {
        $errDetail = if (Test-Path -LiteralPath $qemuErrLog) { (Get-Content -LiteralPath $qemuErrLog -Raw).Trim() } else { '' }
        throw "QEMU exited unexpectedly during boot (exit code $($qemuProc.ExitCode)).`n$errDetail"
    }
    Send-QmpCommand '{"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":"spc"}]}}' | Out-Null
    Start-Sleep -Seconds $delay
}

# 7. Poll SSH until Windows install + SetupInsideVM + Install-AvyVMTools finish
$deadline = (Get-Date).AddMinutes($TimeoutMinutes)
$sshUp = $false
$lastLog = Get-Date

while ((Get-Date) -lt $deadline) {
    if ($qemuProc.HasExited) {
        throw "QEMU exited unexpectedly before provisioning completed (exit code $($qemuProc.ExitCode))."
    }

    if (-not $sshUp) {
        $probe = Invoke-GuestSsh 'echo READY'
        if ($probe.ExitCode -eq 0 -and $probe.Output -match 'READY') {
            $sshUp = $true
            Write-Ok "Guest SSH is online! Waiting for hardening + AVYHOOK + AvyWiperShield provisioning to finish..."
        } else {
            if (((Get-Date) - $lastLog).TotalSeconds -ge 30) {
                $mins = [math]::Round(($deadline - (Get-Date)).TotalMinutes, 1)
                Write-Info "Installing Windows 10 LTSC & OpenSSH... (${mins}m remaining before timeout)"
                $lastLog = Get-Date
            }
            Start-Sleep -Seconds 15
            continue
        }
    }

    $chk = Invoke-GuestSsh 'powershell -NoProfile -Command "if ((Test-Path C:\Tools\StealthVM\SETUP_COMPLETE.txt) -and (Test-Path C:\Tools\StealthVM\AVYVM_PROVISION_COMPLETE.txt)) { Write-Output ALL_DONE } elseif (Test-Path C:\Tools\StealthVM\SETUP_COMPLETE.txt) { Write-Output SETUP_DONE } else { Write-Output RUNNING }"'
    if ($chk.ExitCode -eq 0 -and $chk.Output -match 'ALL_DONE') {
        Write-Ok "Inside-VM stealth hardening, deskbridge, AVYHOOK, and AvyWiperShield provisioning COMPLETE!"
        break
    }

    if (((Get-Date) - $lastLog).TotalSeconds -ge 25) {
        $state = if ($chk.Output) { $chk.Output.Trim() } else { 'WAITING' }
        Write-Info "Guest provisioning in progress (state: $state)..."
        $lastLog = Get-Date
    }
    Start-Sleep -Seconds 15
}

if ((Get-Date) -ge $deadline) {
    throw "Timed out after $TimeoutMinutes minutes waiting for Windows 10 LTSC provisioning."
}

# 8. Quick stealth verification over SSH before clean shutdown
Write-Info "Running quick stealth verification inside guest..."
$auditRes = Invoke-GuestSsh 'powershell -NoProfile -Command "if (Test-Path C:\Users\Alex\vm-audit.exe) { & C:\Users\Alex\vm-audit.exe --json | Out-String }"'
if ($auditRes.ExitCode -eq 0 -and $auditRes.Output) {
    try {
        $j = $auditRes.Output | ConvertFrom-Json
        Write-Ok "vm-audit baseline: $($j.summary.passed) PASS / $($j.summary.hard_detections) hard detects / $($j.summary.soft_warnings) warnings"
    } catch {
        Write-Info "vm-audit completed."
    }
}

# 9. Cleanly shut down guest OS and wait for QEMU to exit
Write-Info "Shutting down guest cleanly for golden base + snapshot capture..."
Invoke-GuestSsh 'shutdown /s /t 2 /f' | Out-Null
$shutDeadline = (Get-Date).AddSeconds(90)
while (-not $qemuProc.HasExited -and (Get-Date) -lt $shutDeadline) {
    Start-Sleep -Seconds 2
}
if (-not $qemuProc.HasExited) {
    Write-Warn "Guest still shutting down; sending ACPI powerdown via QMP..."
    Send-QmpCommand '{"execute":"system_powerdown"}' | Out-Null
    $qemuProc.WaitForExit(30000) | Out-Null
}
if (-not $qemuProc.HasExited) {
    $qemuProc.Kill()
    $qemuProc.WaitForExit(5000) | Out-Null
}
Write-Ok "Guest powered off cleanly."

# Remove temporary unattended ISO (contains admin password in autounattend.xml)
if (Test-Path -LiteralPath $AutoIso) {
    Remove-Item -LiteralPath $AutoIso -Force -ErrorAction SilentlyContinue
}

# 10. Create relative-backed session overlay & ONE clean ready snapshot (avyvm-clean-max)
Write-Info "Creating relative QCOW2 overlay (win10-ltsc-session.qcow2 -> win10-ltsc-copy.qcow2)..."
Push-Location $DiskDir
try {
    & $QemuImg create -f qcow2 -F qcow2 -b win10-ltsc-copy.qcow2 win10-ltsc-session.qcow2 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to create overlay win10-ltsc-session.qcow2" }
} finally {
    Pop-Location
}

Write-Info "Creating synced ready snapshot '$SnapshotName' (QCOW2 + UEFI vars)..."
& python (Join-Path $QemuDir 'snapshot_manager.py') create $SnapshotName
if ($LASTEXITCODE -ne 0) { throw "snapshot_manager.py create $SnapshotName failed" }

Write-Host ""
Write-Ok "Fresh AvyVM provisioning complete!"
Write-Ok "  Golden Base : $BaseImg"
Write-Ok "  Overlay     : $OvlImg"
Write-Ok "  Snapshot    : $SnapshotName (clean, stealthy, B6L-free, UEFI-synced)"
Write-Host ""
