use crate::profile::VmProfile;
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::{json, Value};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

const CREATE_NO_WINDOW: u32 = 0x08000000;

pub struct SshClient {
    pub profile: VmProfile,
}

impl SshClient {
    pub fn new(profile: VmProfile) -> Self {
        Self { profile }
    }

    pub fn is_reachable(&self) -> bool {
        let ip: std::net::IpAddr = self.profile.ssh_host.parse().unwrap_or([127, 0, 0, 1].into());
        let addr = SocketAddr::new(ip, self.profile.ssh_port);
        TcpStream::connect_timeout(&addr, Duration::from_millis(350)).is_ok()
    }

    pub fn ssh_bin() -> &'static str {
        if Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe").is_file() {
            r"C:\Windows\System32\OpenSSH\ssh.exe"
        } else {
            "ssh.exe"
        }
    }

    pub fn scp_bin() -> &'static str {
        if Path::new(r"C:\Windows\System32\OpenSSH\scp.exe").is_file() {
            r"C:\Windows\System32\OpenSSH\scp.exe"
        } else {
            "scp.exe"
        }
    }

    fn base_ssh_args(&self, timeout_sec: u64) -> Vec<String> {
        let mut args = vec![
            "-o".into(), "BatchMode=yes".into(),
            "-o".into(), "StrictHostKeyChecking=no".into(),
            "-o".into(), "UserKnownHostsFile=NUL".into(),
            "-o".into(), format!("ConnectTimeout={}", timeout_sec.clamp(3, 15)),
            "-p".into(), self.profile.ssh_port.to_string(),
        ];
        if !self.profile.ssh_key.is_empty() {
            args.push("-i".into());
            args.push(self.profile.ssh_key.clone());
        }
        args.push(format!("{}@{}", self.profile.ssh_user, self.profile.ssh_host));
        args
    }

    pub fn exec(&self, command: &str, powershell: bool, timeout_sec: u64) -> Result<Value> {
        let t0 = Instant::now();
        let remote_cmd = if powershell {
            let utf16: Vec<u8> = command
                .encode_utf16()
                .flat_map(|u| u.to_le_bytes())
                .collect();
            let enc = B64.encode(utf16);
            format!(
                "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {}",
                enc
            )
        } else {
            command.to_string()
        };

        let mut args = self.base_ssh_args(timeout_sec);
        args.push(remote_cmd);

        let out = Command::new(Self::ssh_bin())
            .args(&args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .context("Failed to spawn ssh.exe")?;

        let exit_code = out.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();

        Ok(json!({
            "ok": exit_code == 0,
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "duration_sec": ((t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0)
        }))
    }

    pub fn exec_ps_json(&self, script: &str, timeout_sec: u64) -> Result<Value> {
        let res = self.exec(script, true, timeout_sec)?;
        let stdout = res["stdout"].as_str().unwrap_or("").trim();
        if stdout.is_empty() {
            let stderr = res["stderr"].as_str().unwrap_or("").trim();
            bail!("Guest PowerShell returned empty output (exit={}): {}", res["exit_code"], stderr);
        }
        serde_json::from_str(stdout)
            .with_context(|| format!("Failed to parse guest JSON: {}", &stdout[..stdout.len().min(300)]))
    }

    pub fn upload(&self, local_path: &Path, remote_path: &str, recursive: bool) -> Result<Value> {
        let t0 = Instant::now();
        let mut args = vec![
            "-O".into(),
            "-o".into(), "BatchMode=yes".into(),
            "-o".into(), "StrictHostKeyChecking=no".into(),
            "-o".into(), "UserKnownHostsFile=NUL".into(),
            "-P".into(), self.profile.ssh_port.to_string(),
        ];
        if !self.profile.ssh_key.is_empty() {
            args.push("-i".into());
            args.push(self.profile.ssh_key.clone());
        }
        if recursive {
            args.push("-r".into());
        }
        args.push(local_path.to_string_lossy().into_owned());
        let norm_remote = remote_path.replace('\\', "/");
        args.push(format!("{}@{}:{}", self.profile.ssh_user, self.profile.ssh_host, norm_remote));

        let out = Command::new(Self::scp_bin())
            .args(&args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .context("Failed to spawn scp.exe")?;

        if !out.status.success() {
            bail!("scp upload failed: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(json!({
            "ok": true,
            "action": "upload",
            "local_path": local_path.to_string_lossy(),
            "remote_path": remote_path,
            "recursive": recursive,
            "duration_sec": ((t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0)
        }))
    }

    pub fn download(&self, remote_path: &str, local_path: &Path, recursive: bool) -> Result<Value> {
        let t0 = Instant::now();
        let mut args = vec![
            "-O".into(),
            "-o".into(), "BatchMode=yes".into(),
            "-o".into(), "StrictHostKeyChecking=no".into(),
            "-o".into(), "UserKnownHostsFile=NUL".into(),
            "-P".into(), self.profile.ssh_port.to_string(),
        ];
        if !self.profile.ssh_key.is_empty() {
            args.push("-i".into());
            args.push(self.profile.ssh_key.clone());
        }
        if recursive {
            args.push("-r".into());
        }
        let norm_remote = remote_path.replace('\\', "/");
        args.push(format!("{}@{}:{}", self.profile.ssh_user, self.profile.ssh_host, norm_remote));
        args.push(local_path.to_string_lossy().into_owned());

        let out = Command::new(Self::scp_bin())
            .args(&args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .context("Failed to spawn scp.exe")?;

        if !out.status.success() {
            bail!("scp download failed: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        let sz = std::fs::metadata(local_path).map(|m| m.len()).unwrap_or(0);
        Ok(json!({
            "ok": true,
            "action": "download",
            "remote_path": remote_path,
            "local_path": local_path.to_string_lossy(),
            "size_bytes": sz,
            "duration_sec": ((t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0)
        }))
    }

    pub fn gui_launch(&self, target: &str, args: &str, workdir: &str) -> Result<Value> {
        let exe = match target.to_ascii_lowercase().as_str() {
            "avyhook" | "x64dbg" => r"C:\Users\Alex\Tools\AVYHOOK\x64\AVYHOOK.exe",
            "avyhook32" | "x32dbg" => r"C:\Users\Alex\Tools\AVYHOOK\x32\AVYHOOK32.exe",
            "avyhook-die" | "die" => r"C:\Users\Alex\Tools\AVYHOOK\DIE\AVYHOOK_die.exe",
            "avyhook-pe" | "pe-bear" => r"C:\Users\Alex\Tools\AVYHOOK\PE-bear\AVYHOOK_pe.exe",
            "avyhook-mon" | "procmon" => r"C:\Users\Alex\Tools\AVYHOOK\Sysinternals\AVYHOOK_mon.exe",
            "avyhook-exp" | "procexp" => r"C:\Users\Alex\Tools\AVYHOOK\Sysinternals\AVYHOOK_exp.exe",
            "avyhook-net" | "tcpview" => r"C:\Users\Alex\Tools\AVYHOOK\Sysinternals\AVYHOOK_net.exe",
            "brave" => r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
            "wipershield" | "avywipershield" => r"C:\Users\Alex\Tools\AvyWiperShield\AvySafeLaunch.exe",
            _ => target,
        };
        let exe_esc = exe.replace('\'', "''");
        let args_esc = args.replace('\'', "''");
        let wd_esc = workdir.replace('\'', "''");
        let ps = format!(
            r#"$ErrorActionPreference='Stop'
$tName = 'AvyGuiLaunch_' + [guid]::NewGuid().ToString('N').Substring(0,8)
$actArgs = @{{ Execute = '{exe}' }}
if ('{args}' -ne '') {{ $actArgs['Argument'] = '{args}' }}
if ('{wd}' -ne '') {{ $actArgs['WorkingDirectory'] = '{wd}' }}
$act = New-ScheduledTaskAction @actArgs
$princ = New-ScheduledTaskPrincipal -UserId 'Alex' -LogonType Interactive -RunLevel Highest
Register-ScheduledTask -TaskName $tName -Action $act -Principal $princ -Force | Out-Null
Start-ScheduledTask -TaskName $tName
Start-Sleep -Milliseconds 350
Unregister-ScheduledTask -TaskName $tName -Confirm:$false -ErrorAction SilentlyContinue
@{{ ok=$true; action='gui_launch'; target='{tgt}'; exe='{exe}'; session='Session 1 (Interactive)' }} | ConvertTo-Json -Compress"#,
            exe = exe_esc,
            args = args_esc,
            wd = wd_esc,
            tgt = target.replace('\'', "''")
        );
        self.exec_ps_json(&ps, 20)
    }

    pub fn validate_rel_path(rel: &str) -> Result<String> {
        let clean = rel.trim().replace('/', "\\").trim_matches('\\').to_string();
        if clean.contains("..") || clean.contains(':') {
            bail!("Invalid relative workspace path: '{}'", rel);
        }
        Ok(clean)
    }

    pub fn workspace_list(&self, rel: &str) -> Result<Value> {
        let clean = Self::validate_rel_path(rel)?;
        let root = self.profile.ai_work_dir.trim_end_matches('\\');
        let full = if clean.is_empty() { root.to_string() } else { format!("{}\\{}", root, clean) };
        let ps = format!(
            r#"$p = '{full}'
if (!(Test-Path $p)) {{ New-Item -ItemType Directory -Force -Path $p | Out-Null }}
$items = @(Get-ChildItem -LiteralPath $p -ErrorAction SilentlyContinue | Sort-Object @{{e={{!$_.PSIsContainer}}}}, Name | ForEach-Object {{
    @{{
        name = $_.Name
        is_dir = [bool]$_.PSIsContainer
        size = if ($_.PSIsContainer) {{ 0 }} else {{ [int64]$_.Length }}
        modified_utc = $_.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
    }}
}})
@{{ ok=$true; root='{root}'; rel_path='{clean}'; full_path=$p; entries=$items }} | ConvertTo-Json -Depth 4 -Compress"#,
            full = full.replace('\'', "''"),
            root = root.replace('\'', "''"),
            clean = clean.replace('\'', "''")
        );
        self.exec_ps_json(&ps, 20)
    }

    pub fn workspace_read(&self, rel: &str, encoding: &str) -> Result<Value> {
        let clean = Self::validate_rel_path(rel)?;
        let root = self.profile.ai_work_dir.trim_end_matches('\\');
        let full = format!("{}\\{}", root, clean);
        let is_hex = encoding.eq_ignore_ascii_case("hex");
        let ps = format!(
            r#"$p = '{full}'
$bytes = [IO.File]::ReadAllBytes($p)
$lim = [Math]::Min($bytes.Length, 262144)
if ({is_hex}) {{
    $sb = New-Object Text.StringBuilder
    for ($i=0; $i -lt $lim; $i += 16) {{
        $cnt = [Math]::Min(16, $lim - $i)
        $hex = ([BitConverter]::ToString($bytes, $i, $cnt)).Replace('-', ' ')
        [void]$sb.AppendLine(("{{0:X8}}  {{1}}" -f $i, $hex))
    }}
    $content = $sb.ToString()
}} else {{
    $content = [Text.Encoding]::UTF8.GetString($bytes, 0, $lim)
}}
@{{ ok=$true; rel_path='{clean}'; size_bytes=$bytes.Length; truncated=($bytes.Length -gt $lim); content=$content }} | ConvertTo-Json -Compress"#,
            full = full.replace('\'', "''"),
            is_hex = if is_hex { "$true" } else { "$false" },
            clean = clean.replace('\'', "''")
        );
        self.exec_ps_json(&ps, 20)
    }

    pub fn workspace_write(&self, rel: &str, content: &str) -> Result<Value> {
        let clean = Self::validate_rel_path(rel)?;
        let root = self.profile.ai_work_dir.trim_end_matches('\\');
        let full = format!("{}\\{}", root, clean);
        let b64 = B64.encode(content.as_bytes());
        let ps = format!(
            r#"$p = '{full}'
$dir = Split-Path -Parent $p
if ($dir -and !(Test-Path $dir)) {{ New-Item -ItemType Directory -Force -Path $dir | Out-Null }}
$bytes = [Convert]::FromBase64String('{b64}')
[IO.File]::WriteAllBytes($p, $bytes)
@{{ ok=$true; rel_path='{clean}'; bytes_written=$bytes.Length }} | ConvertTo-Json -Compress"#,
            full = full.replace('\'', "''"),
            b64 = b64,
            clean = clean.replace('\'', "''")
        );
        self.exec_ps_json(&ps, 20)
    }

    pub fn workspace_mkdir(&self, rel: &str) -> Result<Value> {
        let clean = Self::validate_rel_path(rel)?;
        let root = self.profile.ai_work_dir.trim_end_matches('\\');
        let full = format!("{}\\{}", root, clean);
        let ps = format!(
            r#"New-Item -ItemType Directory -Force -Path '{full}' | Out-Null
@{{ ok=$true; rel_path='{clean}'; full_path='{full}' }} | ConvertTo-Json -Compress"#,
            full = full.replace('\'', "''"),
            clean = clean.replace('\'', "''")
        );
        self.exec_ps_json(&ps, 15)
    }

    pub fn workspace_delete(&self, rel: &str) -> Result<Value> {
        let clean = Self::validate_rel_path(rel)?;
        if clean.is_empty() {
            bail!("Refusing to delete workspace root");
        }
        let root = self.profile.ai_work_dir.trim_end_matches('\\');
        let full = format!("{}\\{}", root, clean);
        let ps = format!(
            r#"Remove-Item -LiteralPath '{full}' -Recurse -Force
@{{ ok=$true; deleted='{clean}' }} | ConvertTo-Json -Compress"#,
            full = full.replace('\'', "''"),
            clean = clean.replace('\'', "''")
        );
        self.exec_ps_json(&ps, 15)
    }

    pub fn proc_list(&self, filter: &str) -> Result<Value> {
        let flt = filter.replace('\'', "''");
        let ps = format!(
            r#"$flt = '{flt}'
$procs = @(Get-CimInstance Win32_Process | Where-Object {{ $flt -eq '' -or $_.Name -like "*$flt*" }} | Select-Object -First 200 | ForEach-Object {{
    @{{
        pid = [int]$_.ProcessId
        ppid = [int]$_.ParentProcessId
        name = [string]$_.Name
        ram_mb = [Math]::Round($_.WorkingSetSize / 1MB, 1)
        path = [string]$_.ExecutablePath
        cmdline = [string]$_.CommandLine
    }}
}})
@{{ ok=$true; count=$procs.Count; processes=$procs }} | ConvertTo-Json -Depth 4 -Compress"#,
            flt = flt
        );
        self.exec_ps_json(&ps, 25)
    }

    pub fn proc_inspect(&self, target: &str) -> Result<Value> {
        let tgt = target.replace('\'', "''");
        let ps = format!(
            r#"$t = '{tgt}'
$p = if ($t -match '^\d+$') {{ Get-Process -Id ([int]$t) -ErrorAction Stop }} else {{ Get-Process -Name $t -ErrorAction Stop | Select-Object -First 1 }}
$mods = @()
try {{ $mods = @($p.Modules | Select-Object -First 80 | ForEach-Object {{ "$($_.ModuleName) @ 0x$($_.BaseAddress.ToInt64().ToString('X')) ($($_.FileName))" }}) }} catch {{}}
$conns = @(Get-NetTCPConnection -OwningProcess $p.Id -ErrorAction SilentlyContinue | ForEach-Object {{ "$($_.LocalAddress):$($_.LocalPort) -> $($_.RemoteAddress):$($_.RemotePort) [$($_.State)]" }})
@{{ ok=$true; pid=$p.Id; name=$p.ProcessName; modules=$mods; connections=$conns }} | ConvertTo-Json -Depth 4 -Compress"#,
            tgt = tgt
        );
        self.exec_ps_json(&ps, 25)
    }

    pub fn get_vm_clipboard(&self) -> Result<Value> {
        let ps = r#"$txt = ''
try { $txt = & 'C:\Users\Alex\Tools\StealthVM\deskbridge.exe' --get-text 2>$null | Out-String } catch {}
if ($txt -eq '') { try { $txt = Get-Clipboard -Raw -ErrorAction SilentlyContinue } catch {} }
@{ ok=$true; text=[string]$txt } | ConvertTo-Json -Compress"#;
        self.exec_ps_json(ps, 12)
    }

    pub fn set_vm_clipboard(&self, text: &str) -> Result<Value> {
        let b64 = B64.encode(text.as_bytes());
        let ps = format!(
            r#"$txt = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}'))
$tmp = [IO.Path]::GetTempFileName()
[IO.File]::WriteAllText($tmp, $txt, [Text.UTF8Encoding]::new($false))
& 'C:\Users\Alex\Tools\StealthVM\deskbridge.exe' --set-text-file $tmp 2>$null | Out-Null
Remove-Item $tmp -Force -ErrorAction SilentlyContinue
@{{ ok=$true; chars=$txt.Length }} | ConvertTo-Json -Compress"#,
            b64 = b64
        );
        self.exec_ps_json(&ps, 12)
    }

    pub fn scyllahide_get(&self, profile: Option<&str>) -> Result<Value> {
        let prof = profile.unwrap_or("").replace('\'', "''");
        let ps = format!(
            r#"$ini = 'C:\Users\Alex\Tools\AVYHOOK\x64\plugins\scylla_hide.ini'
if (!(Test-Path $ini)) {{ $ini = 'C:\Users\Alex\Tools\x64dbg\release\x64\plugins\scylla_hide.ini' }}
$lines = if (Test-Path $ini) {{ Get-Content $ini }} else {{ @() }}
$sec = ''; $profs = @(); $curProf = 'AVYHOOK'; $map = @{{}}
foreach ($ln in $lines) {{
    $t = $ln.Trim()
    if ($t -match '^\[(.+)\]$') {{
        $sec = $Matches[1]
        if ($sec -ne 'SETTINGS') {{ $profs += $sec; $map[$sec] = @{{}} }}
    }} elseif ($t -match '^([^=;#]+)=(.*)$') {{
        $k = $Matches[1].Trim(); $v = $Matches[2].Trim()
        if ($sec -eq 'SETTINGS' -and $k -eq 'CurrentProfile') {{ $curProf = $v }}
        elseif ($sec -ne '' -and $map.ContainsKey($sec)) {{ $map[$sec][$k] = $v }}
    }}
}}
$sel = if ('{prof}' -ne '' -and $map.ContainsKey('{prof}')) {{ '{prof}' }} elseif ($map.ContainsKey($curProf)) {{ $curProf }} elseif ($profs.Count -gt 0) {{ $profs[0] }} else {{ 'AVYHOOK' }}
$settings = if ($map.ContainsKey($sel)) {{ $map[$sel] }} else {{ @{{}} }}
@{{ ok=$true; ini_path=$ini; current_profile=$curProf; selected_profile=$sel; profiles=$profs; settings=$settings }} | ConvertTo-Json -Depth 4 -Compress"#,
            prof = prof
        );
        self.exec_ps_json(&ps, 15)
    }

    pub fn scyllahide_set(&self, action: &str, profile: Option<&str>, settings: Option<&Value>) -> Result<Value> {
        let prof = profile.unwrap_or("AVYHOOK").replace('\'', "''");
        let set_json = settings.map(|v| v.to_string()).unwrap_or_else(|| "{}".into());
        let set_b64 = B64.encode(set_json.as_bytes());
        let ps = format!(
            r#"$ini = 'C:\Users\Alex\Tools\AVYHOOK\x64\plugins\scylla_hide.ini'
$lines = [Collections.Generic.List[string]]::new([IO.File]::ReadAllLines($ini))
$act = '{act}'; $prof = '{prof}'
$upd = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}')) | ConvertFrom-Json
if ($act -eq 'set_profile') {{
    for ($i=0; $i -lt $lines.Count; $i++) {{
        if ($lines[$i].Trim() -match '^CurrentProfile=') {{ $lines[$i] = "CurrentProfile=$prof" }}
    }}
}} else {{
    $inSec = $false
    for ($i=0; $i -lt $lines.Count; $i++) {{
        $t = $lines[$i].Trim()
        if ($t -match '^\[(.+)\]$') {{ $inSec = ($Matches[1] -eq $prof); continue }}
        if ($inSec -and $t -match '^([^=;#]+)=') {{
            $k = $Matches[1].Trim()
            if ($upd.PSObject.Properties[$k]) {{ $lines[$i] = "$k=$($upd.$k)" }}
        }}
    }}
}}
[IO.File]::WriteAllLines($ini, $lines)
@{{ ok=$true; action=$act; profile=$prof }} | ConvertTo-Json -Compress"#,
            act = action.replace('\'', "''"),
            prof = prof,
            b64 = set_b64
        );
        self.exec_ps_json(&ps, 15)
    }

    pub fn debug_server(&self, action: &str, port: Option<u16>) -> Result<Value> {
        let p = port.unwrap_or(self.profile.debug_port);
        let ps = match action {
            "start" => format!(
                r#"Stop-Process -Name dbgsrv -Force -ErrorAction SilentlyContinue
Start-Process 'C:\Users\Alex\Tools\WinDbg\x64\dbgsrv.exe' -ArgumentList '-t','tcp:port={p}' -WindowStyle Hidden
Start-Sleep -Milliseconds 350
$r = [bool](Get-Process -Name dbgsrv -ErrorAction SilentlyContinue)
@{{ ok=$true; action='start'; running=$r; listening=$r; port={p} }} | ConvertTo-Json -Compress"#,
                p = p
            ),
            "stop" => r#"Stop-Process -Name dbgsrv -Force -ErrorAction SilentlyContinue
@{ ok=$true; action='stop'; running=$false; listening=$false } | ConvertTo-Json -Compress"#.to_string(),
            _ => format!(
                r#"$r = [bool](Get-Process -Name dbgsrv -ErrorAction SilentlyContinue)
@{{ ok=$true; action='status'; running=$r; listening=$r; port={p} }} | ConvertTo-Json -Compress"#,
                p = p
            ),
        };
        self.exec_ps_json(&ps, 15)
    }

    pub fn stealth_mode(&self, state: &str) -> Result<Value> {
        let ps = format!(
            r#"if ('{st}' -eq 'on') {{
    Stop-Process -Name dbgsrv,cdb,windbg,x64dbg,x32dbg -Force -ErrorAction SilentlyContinue
}}
@{{ ok=$true; stealth_mode='{st}'; dbgsrv_running=[bool](Get-Process -Name dbgsrv -ErrorAction SilentlyContinue) }} | ConvertTo-Json -Compress"#,
            st = state.replace('\'', "''")
        );
        self.exec_ps_json(&ps, 15)
    }

    pub fn run_benchmark(&self, suite: &str) -> Result<Value> {
        let ps = match suite {
            "vm-audit" => r#"& 'C:\Users\Alex\vm-audit.exe' --json"#,
            "anti-debug-audit" => r#"& 'C:\Users\Alex\Tools\Benchmarks\anti-debug-audit.exe' --json"#,
            "al-khaser-dbg" => r#"& 'C:\Users\Alex\Tools\Benchmarks\al-khaser.exe' --sleep 1 --debug --injection --analysis-tools"#,
            _ => r#"& 'C:\Users\Alex\Tools\Benchmarks\al-khaser.exe' --sleep 1"#,
        };
        let res = self.exec(ps, true, 180)?;
        let stdout = res["stdout"].as_str().unwrap_or("").trim();
        let parsed: Option<Value> = serde_json::from_str(stdout).ok();
        Ok(json!({
            "ok": true,
            "suite": suite,
            "parsed": parsed,
            "stdout": stdout,
            "stderr": res["stderr"],
            "exit_code": res["exit_code"]
        }))
    }

    pub fn guest_re_triage(&self, path: &str, max_strings: usize) -> Result<Value> {
        let p = path.replace('\'', "''");
        let ps = format!(
            r#"$p = '{p}'
$b = [IO.File]::ReadAllBytes($p)
$sha = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
$dieOut = ''
$die = 'C:\Users\Alex\Tools\AVYHOOK\DIE\diec.exe'
if (Test-Path $die) {{ $dieOut = (& $die $p 2>$null | Out-String).Trim() }}
$sb = New-Object Collections.Generic.List[string]
$cur = New-Object Text.StringBuilder
foreach ($c in $b) {{
    if ($c -ge 32 -and $c -le 126) {{ [void]$cur.Append([char]$c) }}
    else {{
        if ($cur.Length -ge 6 -and $cur.Length -le 140 -and $sb.Count -lt {ms}) {{ $sb.Add($cur.ToString()) }}
        [void]$cur.Clear()
    }}
}}
@{{ ok=$true; path=$p; size_bytes=$b.Length; sha256=$sha; die=$dieOut; strings=$sb }} | ConvertTo-Json -Depth 4 -Compress"#,
            p = p,
            ms = max_strings
        );
        self.exec_ps_json(&ps, 30)
    }

    pub fn debug_attach(&self, pid: u32, cdb_cmd: &str, non_invasive: bool) -> Result<Value> {
        let flag = if non_invasive { "-pv" } else { "-pd" };
        let cmd = cdb_cmd.replace('\'', "''");
        let ps = format!(
            r#"$out = (& 'C:\Users\Alex\Tools\WinDbg\x64\cdb.exe' {flag} -p {pid} -c '{cmd}' 2>&1 | Out-String)
@{{ ok=$true; pid={pid}; non_invasive={ni}; output=$out }} | ConvertTo-Json -Compress"#,
            flag = flag,
            pid = pid,
            cmd = cmd,
            ni = if non_invasive { "$true" } else { "$false" }
        );
        self.exec_ps_json(&ps, 35)
    }
}
