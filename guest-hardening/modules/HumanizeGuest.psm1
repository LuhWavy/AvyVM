#Requires -Version 5.1
<#
.SYNOPSIS
    Audits and optionally applies realistic workstation posture ("humanization") to defeat
    sandbox, low-resource, uptime, and reverse-Turing anti-VM checks.

.DESCRIPTION
    Checks:
      - RAM >= 8 GB
      - Logical CPUs >= 4 (and flags odd vCPU counts like 1/3/5/7)
      - System disk capacity >= 100 GB
      - Primary display resolution >= 1920x1080
      - Computer name & username hygiene (flags known sandbox/VM names)
      - Boot uptime (>= 12 minutes recommended to bypass fresh-sandbox checks)
      - Interactive session (checks for RDP remote session)
      - User profile & desktop footprint (Documents/Downloads/Recent files, installed apps, browser profiles)

    When -Apply is passed (and -SkipHumanize is NOT set):
      - Creates realistic benign user workspace folders & sample notes/files with backdated
        timestamps (additive only; never overwrites existing user files; recorded in
        humanize-created.json inside the backup directory for clean rollback).
      - Prints an actionable Browser & Workstation Baseline Checklist.
#>

Set-StrictMode -Version Latest

$script:SandboxHostNames = @(
    'SANDBOX', 'MALWARE', 'ANALYST', 'TEQUILABOOMBOOM', 'HAL9TH', 'JOHN-PC', 'JOHN-DOE',
    'CUCKOO', 'ANYRUN', 'FLARE', 'FLARE-VM', 'REMNUX', 'VMWARE', 'VBOX', 'VIRTUALBOX',
    'QEMU', 'WIN10-VM', 'WIN11-VM', 'TEST-VM', 'TESTPC', 'ADMIN-PC', 'USER-PC', 'WORKSTATION-VM'
)

$script:SandboxUserNames = @(
    'sandbox', 'malware', 'virus', 'sample', 'cuckoo', 'analyst', 'tequilaboomboom',
    'currentuser', 'vmware', 'vbox', 'vboxuser', 'qemu', 'WDAGUtilityAccount', 'john', 'test', 'user'
)

function New-HumanizeFinding {
    param(
        [Parameter(Mandatory = $true)][string]$Check,
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][ValidateSet('PASS', 'WARN', 'FAIL', 'INFO', 'FIXED', 'SKIPPED')][string]$Status,
        [string]$Target = '',
        [string]$CurrentValue = '',
        [string]$Detail = '',
        [string]$Recommendation = ''
    )

    return [PSCustomObject]@{
        Module           = 'HumanizeGuest'
        Check            = $Check
        Category         = $Category
        Status           = $Status
        Volatile         = $false
        PersistenceLayer = 'Guest Hardware Sizing / User Profile Posture'
        Target           = $Target
        CurrentValue     = $CurrentValue
        Detail           = $Detail
        Recommendation   = $Recommendation
    }
}

function Get-BrowserBaselineChecklist {
    return @(
        '1. Install 1-2 mainstream browsers (Chrome / Edge / Firefox) and build real browsing history (15-30 ordinary sites, bookmarks, cookies).',
        '2. Install common everyday workstation software (e.g., 7-Zip, VLC, Notepad++, Adobe Reader / Office, Discord / Spotify) so Uninstall list has > 20 entries.',
        '3. Avoid running protected targets immediately after boot; wait at least 12-15 minutes of uptime.',
        '4. Interact organically before launching target apps (move mouse smoothly across screen, open/close a normal window, type a few keys) to pass reverse-Turing checks.',
        '5. Avoid RDP sessions when testing detectors that query GetSystemMetrics(SM_REMOTESESSION); use physical VFIO monitor or local console.'
    )
}

function Invoke-HumanizeGuestAudit {
    <#
    .SYNOPSIS
        Audits and optionally applies realistic workstation humanization posture.
    #>
    [CmdletBinding()]
    param(
        [switch]$Apply,
        [ValidateSet('Desktop', 'Laptop')][string]$Profile = 'Desktop',
        [string]$BackupDir = ''
    )

    $findings = New-Object System.Collections.ArrayList
    $createdPaths = New-Object System.Collections.ArrayList

    # -------------------------------------------------------------------------
    # 1. RAM >= 8 GB
    # -------------------------------------------------------------------------
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $ramGb = [math]::Round(($cs.TotalPhysicalMemory / 1GB), 2)
        $ramStatus = if ($ramGb -lt 4) { 'FAIL' } elseif ($ramGb -lt 7.5) { 'WARN' } else { 'PASS' }
        [void]$findings.Add((New-HumanizeFinding `
            -Check 'Memory Allocation Baseline (RAM >= 8 GB)' `
            -Category 'Resources' `
            -Status $ramStatus `
            -Target 'TotalPhysicalMemory' `
            -CurrentValue ("{0} GB" -f $ramGb) `
            -Detail $(if ($ramStatus -eq 'PASS') { 'RAM meets realistic modern workstation baseline (>= 8 GB).' } else { 'Low RAM is a classic sandbox/VM heuristic (Pafish/Al-Khaser/VMAware).' }) `
            -Recommendation $(if ($ramStatus -ne 'PASS') { 'Allocate at least 8 GB (preferably 16 GB) RAM to the VM.' } else { '' })))
    }
    catch { }

    # -------------------------------------------------------------------------
    # 2. Logical CPUs >= 4 (and even topology check)
    # -------------------------------------------------------------------------
    try {
        $procs = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop)
        $logicalCpus = 0
        $physicalCores = 0
        foreach ($p in $procs) {
            $logicalCpus += [int]$p.NumberOfLogicalProcessors
            $physicalCores += [int]$p.NumberOfCores
        }
        $isOdd = (($logicalCpus % 2) -ne 0)
        $cpuStatus = if ($logicalCpus -lt 2) { 'FAIL' } elseif ($logicalCpus -lt 4 -or $isOdd) { 'WARN' } else { 'PASS' }
        $cpuDetail = "Cores={0}, LogicalCPUs={1}." -f $physicalCores, $logicalCpus
        if ($isOdd) {
            $cpuDetail += ' Odd vCPU count is an uncommon bare-metal topology flagged by VM heuristics!'
        }
        [void]$findings.Add((New-HumanizeFinding `
            -Check 'CPU Allocation & Topology (>= 4 Logical CPUs, Even Count)' `
            -Category 'Resources' `
            -Status $cpuStatus `
            -Target 'Win32_Processor' `
            -CurrentValue ("{0}C / {1}T" -f $physicalCores, $logicalCpus) `
            -Detail $cpuDetail `
            -Recommendation $(if ($cpuStatus -ne 'PASS') { 'Assign at least 4 logical CPUs with realistic even core/thread topology (e.g., 1 socket, 4 cores, 2 threads/core).' } else { '' })))
    }
    catch { }

    # -------------------------------------------------------------------------
    # 3. System Disk Capacity >= 100 GB
    # -------------------------------------------------------------------------
    try {
        $sysDriveLetter = $env:SystemDrive
        $vol = Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $sysDriveLetter) -ErrorAction Stop
        if ($null -ne $vol -and $vol.Size -gt 0) {
            $diskGb = [math]::Round(($vol.Size / 1GB), 1)
            $freeGb = [math]::Round(($vol.FreeSpace / 1GB), 1)
            $diskStatus = if ($diskGb -lt 60) { 'FAIL' } elseif ($diskGb -lt 100) { 'WARN' } else { 'PASS' }
            [void]$findings.Add((New-HumanizeFinding `
                -Check 'System Disk Capacity (>= 100 GB)' `
                -Category 'Resources' `
                -Status $diskStatus `
                -Target $sysDriveLetter `
                -CurrentValue ("{0} GB total ({1} GB free)" -f $diskGb, $freeGb) `
                -Detail $(if ($diskStatus -eq 'PASS') { 'System volume exceeds 100 GB sandbox size threshold.' } else { 'Small virtual disks (< 60-100 GB) are flagged by Pafish/Al-Khaser/VMAware.' }) `
                -Recommendation $(if ($diskStatus -ne 'PASS') { 'Provision at least a 128 GB - 256 GB virtual disk (or pass through a physical NVMe SSD).' } else { '' })))
        }
    }
    catch { }

    # -------------------------------------------------------------------------
    # 4. Screen Resolution >= 1920x1080
    # -------------------------------------------------------------------------
    try {
        $vcs = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop)
        $bestW = 0
        $bestH = 0
        foreach ($v in $vcs) {
            if ($null -ne $v.CurrentHorizontalResolution -and [int]$v.CurrentHorizontalResolution -gt $bestW) {
                $bestW = [int]$v.CurrentHorizontalResolution
                $bestH = [int]$v.CurrentVerticalResolution
            }
        }
        $resStatus = if ($bestW -eq 0) { 'INFO' } elseif ($bestW -lt 1280 -or $bestH -lt 720) { 'FAIL' } elseif ($bestW -lt 1920 -or $bestH -lt 1080) { 'WARN' } else { 'PASS' }
        [void]$findings.Add((New-HumanizeFinding `
            -Check 'Screen Resolution Baseline (>= 1920x1080)' `
            -Category 'Resources' `
            -Status $resStatus `
            -Target 'Primary Display' `
            -CurrentValue ("{0}x{1}" -f $bestW, $bestH) `
            -Detail $(if ($resStatus -eq 'PASS') { 'Screen resolution meets modern Full HD+ workstation baseline.' } elseif ($resStatus -eq 'INFO') { 'Display resolution unavailable in current session context.' } else { 'Low screen resolution (< 1920x1080) is commonly flagged as a VM/sandbox display.' }) `
            -Recommendation $(if ($resStatus -in @('FAIL', 'WARN')) { 'Set display resolution to at least 1920x1080.' } else { '' })))
    }
    catch { }

    # -------------------------------------------------------------------------
    # 5. Computer Name & Username Hygiene
    # -------------------------------------------------------------------------
    $compName = [string]$env:COMPUTERNAME
    $userName = [string]$env:USERNAME
    $hostFlagged = $false
    $userFlagged = $false

    foreach ($badHost in $script:SandboxHostNames) {
        if ($compName -ieq $badHost -or $compName -match '(?i)(VBOX|VMWARE|QEMU|SANDBOX|MALWARE|CUCKOO)') {
            $hostFlagged = $true
            break
        }
    }
    foreach ($badUser in $script:SandboxUserNames) {
        if ($userName -ieq $badUser) {
            $userFlagged = $true
            break
        }
    }

    if ($hostFlagged -or $userFlagged) {
        $suggestedHost = if ($Profile -eq 'Laptop') { 'LAPTOP-K7M4P2N9' } else { 'WORKSTATION-M9R2' }
        [void]$findings.Add((New-HumanizeFinding `
            -Check 'Computer Name & Username Hygiene' `
            -Category 'Identity' `
            -Status 'FAIL' `
            -Target 'COMPUTERNAME / USERNAME' `
            -CurrentValue ("Host='{0}', User='{1}'" -f $compName, $userName) `
            -Detail 'Generic sandbox/VM hostname or username detected! Flagged by Al-Khaser, Pafish, and malware sandboxes.' `
            -Recommendation ("Rename manually to a realistic name (e.g., `Rename-Computer -NewName '{0}' -Restart`) and use a realistic human local username." -f $suggestedHost)))
    }
    else {
        [void]$findings.Add((New-HumanizeFinding `
            -Check 'Computer Name & Username Hygiene' `
            -Category 'Identity' `
            -Status 'PASS' `
            -Target 'COMPUTERNAME / USERNAME' `
            -CurrentValue ("Host='{0}', User='{1}'" -f $compName, $userName) `
            -Detail 'Hostname and username do not match known sandbox/VM blacklists.'))
    }

    # -------------------------------------------------------------------------
    # 6. System Uptime Check (>= 12 minutes)
    # -------------------------------------------------------------------------
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $uptimeSpan = (Get-Date) - $os.LastBootUpTime
        $uptimeMins = [math]::Round($uptimeSpan.TotalMinutes, 1)
        $uptimeStatus = if ($uptimeMins -lt 12) { 'WARN' } else { 'PASS' }
        [void]$findings.Add((New-HumanizeFinding `
            -Check 'System Uptime Check (>= 12 minutes)' `
            -Category 'Behavioral' `
            -Status $uptimeStatus `
            -Target 'LastBootUpTime' `
            -CurrentValue ("{0} minutes (booted {1})" -f $uptimeMins, $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')) `
            -Detail $(if ($uptimeStatus -eq 'PASS') { 'System uptime exceeds fresh-sandbox threshold (>= 12 min).' } else { 'Uptime < 12 minutes can trigger fresh-sandbox checks (Pafish/Al-Khaser).' }) `
            -Recommendation $(if ($uptimeStatus -ne 'PASS') { 'Let the guest run for at least 12-15 minutes before launching anti-VM protected targets.' } else { '' })))
    }
    catch { }

    # -------------------------------------------------------------------------
    # 7. Interactive Session Check (RDP vs Local Console)
    # -------------------------------------------------------------------------
    $sessionName = if ($null -ne $env:SESSIONNAME) { [string]$env:SESSIONNAME } else { 'Unknown' }
    $isRdp = ($sessionName -match '^RDP-')
    [void]$findings.Add((New-HumanizeFinding `
        -Check 'Interactive Session Type (Non-RDP Check)' `
        -Category 'Behavioral' `
        -Status $(if ($isRdp) { 'WARN' } else { 'PASS' }) `
        -Target 'SESSIONNAME' `
        -CurrentValue $sessionName `
        -Detail $(if ($isRdp) { 'Active RDP session detected (GetSystemMetrics(SM_REMOTESESSION) returns non-zero).' } else { 'Local interactive session (not RDP).' }) `
        -Recommendation $(if ($isRdp) { 'Use direct VFIO display output or local VM console rather than RDP during anti-VM testing.' } else { '' })))

    # -------------------------------------------------------------------------
    # 8. User Profile Footprint, Recent Files, Installed Apps & Browser Profiles
    # -------------------------------------------------------------------------
    $docsDir = [Environment]::GetFolderPath('MyDocuments')
    $recentDir = [Environment]::GetFolderPath('Recent')
    $docsFiles = @()
    if (-not [string]::IsNullOrWhiteSpace($docsDir) -and (Test-Path -LiteralPath $docsDir)) {
        $docsFiles = @(Get-ChildItem -LiteralPath $docsDir -File -Recurse -Depth 2 -ErrorAction SilentlyContinue | Select-Object -First 50)
    }
    $recentFiles = @()
    if (-not [string]::IsNullOrWhiteSpace($recentDir) -and (Test-Path -LiteralPath $recentDir)) {
        $recentFiles = @(Get-ChildItem -LiteralPath $recentDir -File -ErrorAction SilentlyContinue | Select-Object -First 50)
    }

    # Check browser profile footprints
    $browserProfiles = New-Object System.Collections.ArrayList
    $browserChecks = @(
        @{ Name = 'Edge';    Path = (Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\User Data\Default\History') },
        @{ Name = 'Chrome';  Path = (Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data\Default\History') },
        @{ Name = 'Firefox'; Path = (Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles') },
        @{ Name = 'Brave';   Path = (Join-Path $env:LOCALAPPDATA 'BraveSoftware\Brave-Browser\User Data\Default\History') }
    )
    foreach ($b in $browserChecks) {
        if (Test-Path -LiteralPath $b.Path) {
            [void]$browserProfiles.Add($b.Name)
        }
    }

    # Count installed applications (standard Uninstall registry keys)
    $appCount = 0
    foreach ($uninstKey in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )) {
        $items = @(Get-ItemProperty -Path $uninstKey -ErrorAction SilentlyContinue | Where-Object { $_.PSObject.Properties.Name -contains 'DisplayName' -and -not [string]::IsNullOrWhiteSpace($_.DisplayName) })
        $appCount += $items.Count
    }

    $looksSterile = ($docsFiles.Count -lt 5) -or ($recentFiles.Count -lt 5) -or ($browserProfiles.Count -eq 0) -or ($appCount -lt 15)

    if ($Apply) {
        # Safe additive workstation scaffolding ONLY in user's Documents\Workspace_Notes (never overwrites existing files)
        $scaffoldFolders = @(
            (Join-Path $docsDir 'Notes'),
            (Join-Path $docsDir 'Projects'),
            (Join-Path $docsDir 'Reference')
        )
        foreach ($folder in $scaffoldFolders) {
            if (-not (Test-Path -LiteralPath $folder)) {
                New-Item -Path $folder -ItemType Directory -Force | Out-Null
                [void]$createdPaths.Add($folder)
            }
        }

        $sampleFiles = @(
            @{ Path = (Join-Path $docsDir 'Notes\weekly-tasks.txt');       DaysAgo = 14; Body = "Weekly checklist:`r`n- Review backup schedule`r`n- Update home router firmware`r`n- Organize tax receipts folder`r`n- Follow up on monitor calibration settings`r`n" },
            @{ Path = (Join-Path $docsDir 'Notes\reading-list.md');        DaysAgo = 27; Body = "# Reading List`r`n- Designing Data-Intensive Applications`r`n- The Pragmatic Programmer`r`n- Clean Architecture`r`n" },
            @{ Path = (Join-Path $docsDir 'Projects\budget-2026.csv');     DaysAgo = 9;  Body = "Month,Category,Planned,Actual`r`nJan,Utilities,145,138`r`nFeb,Internet,70,70`r`nMar,Groceries,480,462`r`n" },
            @{ Path = (Join-Path $docsDir 'Reference\shortcuts.txt');      DaysAgo = 41; Body = "Useful Windows Shortcuts:`r`nWin+Shift+S : Snipping Tool`r`nWin+V : Clipboard History`r`nCtrl+Shift+Esc : Task Manager`r`n" }
        )

        $newFileCount = 0
        foreach ($sf in $sampleFiles) {
            if (-not (Test-Path -LiteralPath $sf.Path)) {
                Set-Content -LiteralPath $sf.Path -Value $sf.Body -Encoding UTF8
                $stamp = (Get-Date).AddDays(-$sf.DaysAgo).AddMinutes(-(Get-Random -Minimum 15 -Maximum 600))
                try {
                    (Get-Item -LiteralPath $sf.Path).CreationTime   = $stamp
                    (Get-Item -LiteralPath $sf.Path).LastWriteTime  = $stamp
                    (Get-Item -LiteralPath $sf.Path).LastAccessTime = $stamp.AddDays(1)
                }
                catch { }
                [void]$createdPaths.Add($sf.Path)
                $newFileCount++
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($BackupDir) -and $createdPaths.Count -gt 0) {
            $createdPaths | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $BackupDir 'humanize-created.json') -Encoding UTF8
        }

        [void]$findings.Add((New-HumanizeFinding `
            -Check 'User Profile Footprint & Browser Baseline' `
            -Category 'Workstation-Humanize' `
            -Status $(if ($newFileCount -gt 0) { 'FIXED' } elseif ($looksSterile) { 'WARN' } else { 'PASS' }) `
            -Target $docsDir `
            -CurrentValue ("Docs={0}, Recent={1}, Apps={2}, Browsers=[{3}]" -f ($docsFiles.Count + $newFileCount), $recentFiles.Count, $appCount, ($browserProfiles -join ',')) `
            -Detail $(if ($newFileCount -gt 0) { "Created {0} benign backdated profile file(s) in Documents (recorded in humanize-created.json for rollback)." -f $newFileCount } else { "Workstation profile baseline checked; existing benign files retained." }) `
            -Recommendation 'Complete the Browser & Desktop Baseline Checklist (browsing history, everyday desktop apps, organic input).'))
    }
    else {
        [void]$findings.Add((New-HumanizeFinding `
            -Check 'User Profile Footprint & Browser Baseline' `
            -Category 'Workstation-Humanize' `
            -Status $(if ($looksSterile) { 'WARN' } else { 'PASS' }) `
            -Target $docsDir `
            -CurrentValue ("Docs={0}, Recent={1}, Apps={2}, Browsers=[{3}]" -f $docsFiles.Count, $recentFiles.Count, $appCount, ($browserProfiles -join ',')) `
            -Detail $(if ($looksSterile) { 'Profile looks relatively sparse/freshly cloned (few documents, recent items, apps, or browser histories).' } else { 'Realistic user profile footprint, installed apps, and browser profile history present.' }) `
            -Recommendation $(if ($looksSterile) { 'Run with -Apply (without -SkipHumanize) to seed benign profile scaffolding and follow the Browser Baseline Checklist.' } else { '' })))
    }

    return [PSCustomObject]@{
        Findings     = $findings.ToArray()
        CreatedPaths = $createdPaths.ToArray()
        Checklist    = Get-BrowserBaselineChecklist
    }
}

Export-ModuleMember -Function @(
    'Invoke-HumanizeGuestAudit',
    'Get-BrowserBaselineChecklist'
)
