//! Native Rust Always-On Host <-> VM Clipboard & Drop-Folder Sync Daemon.
//! Uses Win32 Clipboard APIs + persistent OpenSSH relay to guest `deskbridge.exe --relay`,
//! consuming ~2 MB RAM with zero Python runtime dependency.
use crate::profile::VmProfile;
use crate::ssh::SshClient;
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, SystemTime};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber,
    IsClipboardFormatAvailable, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::UI::Shell::DragQueryFileW;

const CREATE_NO_WINDOW: u32 = 0x08000000;
const CF_UNICODETEXT: u32 = 13;
const CF_HDROP: u32 = 15;

pub fn status_file_path(project_root: &Path) -> PathBuf {
    project_root.join("windows-host").join("qemu").join(".auto_sync_status.json")
}

pub fn drop_dir_path() -> PathBuf {
    let home = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join("Desktop").join("AvyVM").join("VM-Drop")
}

pub fn read_host_clipboard_text() -> Option<String> {
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0 {
            return None;
        }
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return None;
        }
        let h: HANDLE = GetClipboardData(CF_UNICODETEXT);
        let mut out = None;
        if !h.is_null() {
            let ptr = GlobalLock(h) as *const u16;
            if !ptr.is_null() {
                let mut len = 0usize;
                while len < 1_048_576 && *ptr.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(ptr, len);
                out = Some(String::from_utf16_lossy(slice));
                GlobalUnlock(h);
            }
        }
        CloseClipboard();
        out
    }
}

pub fn write_host_clipboard_text(text: &str) -> bool {
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return false;
        }
        EmptyClipboard();
        let mut wide: Vec<u16> = text.encode_utf16().collect();
        wide.push(0);
        let bytes = wide.len() * 2;
        let h = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if h.is_null() {
            CloseClipboard();
            return false;
        }
        let ptr = GlobalLock(h) as *mut u16;
        if !ptr.is_null() {
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            GlobalUnlock(h);
            SetClipboardData(CF_UNICODETEXT, h);
            CloseClipboard();
            return true;
        }
        CloseClipboard();
        false
    }
}

pub fn read_host_clipboard_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    unsafe {
        if IsClipboardFormatAvailable(CF_HDROP) == 0 {
            return files;
        }
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return files;
        }
        let h = GetClipboardData(CF_HDROP);
        if !h.is_null() {
            let count = DragQueryFileW(h as _, u32::MAX, std::ptr::null_mut(), 0);
            for i in 0..count.min(32) {
                let len = DragQueryFileW(h as _, i, std::ptr::null_mut(), 0);
                if len > 0 {
                    let mut buf = vec![0u16; (len + 1) as usize];
                    DragQueryFileW(h as _, i, buf.as_mut_ptr(), len + 1);
                    let s = String::from_utf16_lossy(&buf[..len as usize]);
                    let p = PathBuf::from(s);
                    if p.is_file() {
                        files.push(p);
                    }
                }
            }
        }
        CloseClipboard();
    }
    files
}

fn sha256_str(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    format!("{:x}", h.finalize())
}

fn write_status(
    path: &Path,
    running: bool,
    connected: bool,
    synced: u64,
    dir: &str,
    kind: &str,
    detail: &str,
    err: Option<&str>,
) {
    let payload = json!({
        "running": running,
        "connected": connected,
        "pid": std::process::id(),
        "engine": "rust-avyvm-sync",
        "synced_count": synced,
        "last_direction": dir,
        "last_kind": kind,
        "last_detail": detail,
        "last_error": err,
        "drop_dir": drop_dir_path().to_string_lossy()
    });
    let _ = fs::write(path, serde_json::to_string_pretty(&payload).unwrap_or_default());
}

/// Runs the native Rust Host <-> VM clipboard & drop-folder daemon until `stop_flag` is set.
pub fn run_sync_daemon(profile: VmProfile, project_root: PathBuf, stop_flag: Arc<AtomicBool>) -> Result<()> {
    let st_path = status_file_path(&project_root);
    let drop_dir = drop_dir_path();
    let _ = fs::create_dir_all(&drop_dir);
    let ssh = SshClient::new(profile.clone());

    let mut synced_count = 0u64;
    let mut last_seq = unsafe { GetClipboardSequenceNumber() };
    let mut last_hash = String::new();
    let mut seen_drops: HashMap<PathBuf, SystemTime> = HashMap::new();

    if let Ok(rd) = fs::read_dir(&drop_dir) {
        for e in rd.flatten() {
            if let Ok(md) = e.metadata() {
                if let Ok(mt) = md.modified() {
                    seen_drops.insert(e.path(), mt);
                }
            }
        }
    }

    write_status(&st_path, true, false, 0, "", "", "Starting native Rust sync daemon", None);

    while !stop_flag.load(Ordering::Relaxed) {
        if !ssh.is_reachable() {
            write_status(&st_path, true, false, synced_count, "", "", "Waiting for guest SSH", None);
            std::thread::sleep(Duration::from_millis(900));
            continue;
        }

        // Open persistent SSH relay to guest deskbridge.exe --relay
        let mut args = vec![
            "-o".into(), "BatchMode=yes".into(),
            "-o".into(), "StrictHostKeyChecking=no".into(),
            "-o".into(), "UserKnownHostsFile=NUL".into(),
            "-p".into(), profile.ssh_port.to_string(),
        ];
        if !profile.ssh_key.is_empty() {
            args.push("-i".into());
            args.push(profile.ssh_key.clone());
        }
        args.push(format!("{}@{}", profile.ssh_user, profile.ssh_host));
        args.push(r#"C:\Users\Alex\Tools\StealthVM\deskbridge.exe --relay"#.into());

        let mut child = match Command::new(SshClient::ssh_bin())
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                write_status(&st_path, true, false, synced_count, "", "", "", Some(&e.to_string()));
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
        };

        let mut stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let connected = Arc::new(AtomicBool::new(true));
        let conn_rx = connected.clone();
        let stop_rx = stop_flag.clone();
        let st_rx = st_path.clone();

        // Reader thread: receives VM -> Host clipboard updates from deskbridge --relay
        let reader_handle = std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            while !stop_rx.load(Ordering::Relaxed) {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                            if v["type"].as_str() == Some("text") {
                                if let Some(b64) = v["b64"].as_str() {
                                    if let Ok(raw) = B64.decode(b64) {
                                        if let Ok(txt) = String::from_utf8(raw) {
                                            write_host_clipboard_text(&txt);
                                            write_status(&st_rx, true, true, 1, "vm_to_host", "text", &format!("{} chars", txt.len()), None);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            conn_rx.store(false, Ordering::Relaxed);
        });

        write_status(&st_path, true, true, synced_count, "", "", "Connected (Rust native bridge)", None);

        while connected.load(Ordering::Relaxed) && !stop_flag.load(Ordering::Relaxed) {
            // 1. Check host clipboard changes
            let seq = unsafe { GetClipboardSequenceNumber() };
            if seq != last_seq {
                last_seq = seq;
                let files = read_host_clipboard_files();
                if !files.is_empty() {
                    for f in files {
                        if let Some(name) = f.file_name().and_then(|n| n.to_str()) {
                            let remote = format!("{}\\Inbox\\{}", profile.ai_work_dir.trim_end_matches('\\'), name);
                            if ssh.upload(&f, &remote, false).is_ok() {
                                let cmd = json!({ "op": "set_files", "paths": [remote] });
                                let _ = writeln!(stdin, "{}", cmd);
                                let _ = stdin.flush();
                                synced_count += 1;
                                write_status(&st_path, true, true, synced_count, "host_to_vm", "file", name, None);
                            }
                        }
                    }
                } else if let Some(txt) = read_host_clipboard_text() {
                    let h = sha256_str(&txt);
                    if h != last_hash && !txt.is_empty() && txt.len() <= 2 * 1024 * 1024 {
                        last_hash = h;
                        let cmd = json!({ "op": "set_text", "b64": B64.encode(txt.as_bytes()) });
                        if writeln!(stdin, "{}", cmd).is_err() || stdin.flush().is_err() {
                            break;
                        }
                        synced_count += 1;
                        write_status(&st_path, true, true, synced_count, "host_to_vm", "text", &format!("{} chars", txt.len()), None);
                    }
                }
            }

            // 2. Check Desktop\VM-Drop folder for new dropped files
            if let Ok(rd) = fs::read_dir(&drop_dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if !p.is_file() { continue; }
                    if let Ok(md) = entry.metadata() {
                        if let Ok(mt) = md.modified() {
                            if seen_drops.get(&p) != Some(&mt) {
                                seen_drops.insert(p.clone(), mt);
                                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                                    let remote = format!("{}\\Inbox\\{}", profile.ai_work_dir.trim_end_matches('\\'), name);
                                    if ssh.upload(&p, &remote, false).is_ok() {
                                        let cmd = json!({ "op": "set_files", "paths": [remote] });
                                        let _ = writeln!(stdin, "{}", cmd);
                                        let _ = stdin.flush();
                                        synced_count += 1;
                                        write_status(&st_path, true, true, synced_count, "host_to_vm", "drop", name, None);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            std::thread::sleep(Duration::from_millis(120));
        }

        let _ = child.kill();
        let _ = child.wait();
        let _ = reader_handle.join();
    }

    write_status(&st_path, false, false, synced_count, "", "", "Stopped", None);
    Ok(())
}
