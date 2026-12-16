#![cfg_attr(windows, windows_subsystem = "windows")]

use anyhow::Result;
use avyvm_core::lifecycle::VmLifecycle;
use avyvm_core::profile::VmProfile;
use avyvm_core::qmp::QmpClient;
use avyvm_core::snapshot::SnapshotManager;
use avyvm_core::ssh::SshClient;
use avyvm_core::sync::{
    drop_dir_path, read_host_clipboard_text, run_sync_daemon, status_file_path,
    write_host_clipboard_text,
};
use avyvm_core::telemetry::{clear_events, read_feed};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use rand::RngCore;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};

const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Parser)]
#[command(name = "avyvm-control-center", version, about = "AvyVM Native Rust Control Center")]
struct Args {
    #[arg(long, default_value_t = 47890)]
    port: u16,
    #[arg(long)]
    profile: Option<PathBuf>,
    #[arg(long)]
    server_only: bool,
    #[arg(long)]
    no_auto_exit: bool,
}

struct SyncHandle {
    stop_flag: Arc<AtomicBool>,
    running: bool,
}

struct AppState {
    root: PathBuf,
    ui_dir: PathBuf,
    profile_path: PathBuf,
    auth_token: String,
    auto_exit: bool,
    last_heartbeat: Mutex<Instant>,
    seen_client: AtomicBool,
    shutdown: Arc<AtomicBool>,
    sync_handle: Mutex<Option<SyncHandle>>,
}

impl AppState {
    fn load_profile(&self) -> Result<VmProfile> {
        VmProfile::load(&self.profile_path)
    }

    fn touch(&self) {
        self.seen_client.store(true, Ordering::Relaxed);
        if let Ok(mut g) = self.last_heartbeat.lock() {
            *g = Instant::now();
        }
    }

    fn sync_status(&self) -> Value {
        let st_file = status_file_path(&self.root);
        let rust_running = self
            .sync_handle
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|h| h.running))
            .unwrap_or(false);
        let mut data = fs::read_to_string(&st_file)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .unwrap_or_else(|| json!({}));
        let running = rust_running || data["running"].as_bool().unwrap_or(false);
        let connected = running && data["connected"].as_bool().unwrap_or(false);
        let last_event = if !running {
            "Stopped".to_string()
        } else if connected {
            let det = data["last_detail"].as_str().unwrap_or("Connected (Rust native bridge)");
            format!("Connected · {}", det)
        } else {
            "Running · waiting for guest SSH/deskbridge".to_string()
        };
        data["running"] = json!(running);
        data["connected"] = json!(connected);
        data["last_event"] = json!(last_event);
        data["sync_count"] = json!(data["synced_count"].as_u64().unwrap_or(0));
        data["drop_dir"] = json!(drop_dir_path().to_string_lossy());
        data
    }

    fn start_sync(&self) -> Value {
        if let Ok(mut guard) = self.sync_handle.lock() {
            if guard.as_ref().map(|h| h.running).unwrap_or(false) {
                drop(guard);
                return self.sync_status();
            }
            if let Ok(prof) = self.load_profile() {
                let stop_flag = Arc::new(AtomicBool::new(false));
                let sf = stop_flag.clone();
                let root = self.root.clone();
                std::thread::spawn(move || {
                    let _ = run_sync_daemon(prof, root, sf);
                });
                *guard = Some(SyncHandle {
                    stop_flag,
                    running: true,
                });
            }
        }
        std::thread::sleep(Duration::from_millis(250));
        self.sync_status()
    }

    fn stop_sync(&self) -> Value {
        if let Ok(mut guard) = self.sync_handle.lock() {
            if let Some(h) = guard.take() {
                h.stop_flag.store(true, Ordering::Relaxed);
            }
        }
        let st_file = status_file_path(&self.root);
        let _ = fs::write(
            &st_file,
            serde_json::to_string_pretty(&json!({
                "running": false,
                "connected": false,
                "synced_count": 0,
                "drop_dir": drop_dir_path().to_string_lossy()
            }))
            .unwrap_or_default(),
        );
        self.sync_status()
    }
}

fn check_auth(headers: &HeaderMap, state: &AppState) -> Result<(), Response> {
    let tok = headers
        .get("X-Control-Token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if tok.is_empty() || tok != state.auth_token {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "Forbidden: missing or invalid X-Control-Token" })),
        )
            .into_response());
    }
    Ok(())
}

fn err_resp(e: anyhow::Error) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "ok": false, "error": e.to_string() })),
    )
        .into_response()
}

fn sanitize_filename(name: &str) -> Result<String> {
    let base = Path::new(name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .trim();
    if base.is_empty() || base == "." || base == ".." || base.chars().any(|c| "<>:\"/\\|?*\0".contains(c)) {
        anyhow::bail!("Invalid filename: '{}'", name);
    }
    Ok(base.to_string())
}

fn downloads_dir() -> PathBuf {
    let home = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join("Desktop").join("AvyVM").join("VM-Downloads")
}

// ---------- Static UI Routes ----------
async fn serve_index(State(st): State<Arc<AppState>>) -> Response {
    st.touch();
    let idx = st.ui_dir.join("index.html");
    match fs::read_to_string(&idx) {
        Ok(html) => {
            let meta = format!(r#"<meta name="cc-token" content="{}">"#, st.auth_token);
            let body = html.replacen("<!--CC_TOKEN_META-->", &meta, 1);
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                body,
            )
                .into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, format!("Missing index.html: {}", e)).into_response(),
    }
}

async fn serve_static(
    State(st): State<Arc<AppState>>,
    axum::extract::Path(file): axum::extract::Path<String>,
) -> Response {
    if file.contains("..") || file.contains('/') || file.contains('\\') {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = st.ui_dir.join(&file);
    match fs::read(&path) {
        Ok(bytes) => {
            let mime = match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
                "css" => "text/css; charset=utf-8",
                "js" => "application/javascript; charset=utf-8",
                "png" => "image/png",
                "svg" => "image/svg+xml",
                "ico" => "image/x-icon",
                _ => "application/octet-stream",
            };
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, mime), (header::CACHE_CONTROL, "no-store")],
                bytes,
            )
                .into_response()
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

// ---------- API GET Handlers ----------
async fn api_status(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        let lc = VmLifecycle::new(prof.clone(), &st.root);
        let mut status = lc.full_status(true);
        let pwr_str = status["power_state"].as_str().unwrap_or("poweroff").to_string();
        let qmp_ok = status["qmp"]["reachable"].as_bool().unwrap_or(false);
        status["vm"] = json!({
            "power_state": pwr_str,
            "vm_name": prof.vm_name,
            "qmp_reachable": qmp_ok,
        });
        let snap_count = SnapshotManager::from_root(&st.root)
            .list()
            .ok()
            .and_then(|v| v["count"].as_u64())
            .unwrap_or(0);
        status["snapshot_count"] = json!(snap_count);
        let ssh_ok = status["ssh"]["reachable"].as_bool().unwrap_or(false);
        let dbg = if ssh_ok {
            SshClient::new(prof.clone())
                .debug_server("status", None)
                .unwrap_or_else(|_| json!({ "running": false, "listening": false }))
        } else {
            json!({ "running": false, "listening": false })
        };
        status["debug_server"] = dbg;
        status["clipboard_sync"] = st.sync_status();
        status["engine"] = json!("rust-axum-v2.0");
        status["profile_summary"] = json!({
            "qemu_memory_mb": prof.qemu_memory_mb,
            "qemu_cpu_brand": prof.qemu_cpu_brand,
            "qemu_stealth": prof.qemu_stealth,
            "qemu_usb_tablet": prof.qemu_usb_tablet,
            "qemu_oem_tables": prof.qemu_oem_tables,
            "ai_work_dir": prof.ai_work_dir,
        });
        Ok(status)
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_screenshot(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let prof = st.load_profile()?;
        QmpClient::new(prof.qmp_port).screendump_png_bytes()
    })
    .await;
    match res {
        Ok(Ok(png)) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "no-store")],
            png,
        )
            .into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_workspace(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let rel = q.get("path").cloned().unwrap_or_default();
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).workspace_list(&rel)
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_workspace_read(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let rel = q.get("path").cloned().unwrap_or_default();
    let enc = q.get("encoding").cloned().unwrap_or_else(|| "utf-8".into());
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).workspace_read(&rel, &enc)
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_clipboard_get(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let refresh = q.get("refresh").map(|v| v != "0").unwrap_or(true);
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut vm_clip = Value::Null;
        let mut vm_err = Value::Null;
        if refresh {
            let prof = st.load_profile()?;
            match SshClient::new(prof).get_vm_clipboard() {
                Ok(v) => vm_clip = v,
                Err(e) => vm_err = json!(e.to_string()),
            }
        }
        Ok(json!({
            "ok": true,
            "vm_clipboard": vm_clip,
            "vm_error": vm_err,
            "clipboard_sync": st.sync_status()
        }))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_scyllahide_get(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let prof_arg = q.get("profile").cloned();
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).scyllahide_get(prof_arg.as_deref())
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_debug_server_get(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).debug_server("status", None)
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_processes(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let flt = q.get("filter").cloned().unwrap_or_default();
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).proc_list(&flt)
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_processes_inspect(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let tgt = q.get("target").cloned().unwrap_or_default();
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).proc_inspect(&tgt)
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_snapshots_get(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || SnapshotManager::from_root(&st.root).list()).await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_agent_feed_get(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let since = q.get("since").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let limit = q.get("limit").and_then(|v| v.parse::<usize>().ok()).unwrap_or(120);
    let mut feed = read_feed(&st.root, since, limit);
    let rust_cli = st.root.join("rust-host").join("target").join("release").join("avyvm.exe");
    let cli_str = rust_cli.to_string_lossy().into_owned();
    let prof_str = st.profile_path.to_string_lossy().into_owned();

    let antigravity_cfg = serde_json::to_string_pretty(&json!({
        "mcpServers": {
            "avyvm-control": {
                "command": cli_str,
                "args": ["--agent", "Antigravity", "mcp", "--profile", prof_str]
            }
        }
    }))
    .unwrap_or_default();

    let opencode_cfg = serde_json::to_string_pretty(&json!({
        "mcp": {
            "avyvm-control": {
                "type": "local",
                "command": [cli_str, "--agent", "OpenCode", "mcp", "--profile", prof_str],
                "enabled": true
            }
        }
    }))
    .unwrap_or_default();

    let cli_toml = cli_str.replace('\\', "\\\\");
    let prof_toml = prof_str.replace('\\', "\\\\");
    let codex_cfg = format!(
        "[mcp_servers.avyvm-control]\ncommand = \"{}\"\nargs = [\"--agent\", \"Codex\", \"mcp\", \"--profile\", \"{}\"]\n",
        cli_toml, prof_toml
    );

    feed["configs"] = json!({
        "antigravity": antigravity_cfg,
        "opencode": opencode_cfg,
        "codex": codex_cfg
    });
    Json(feed).into_response()
}

async fn api_agent_feed_clear(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    clear_events(&st.root);
    Json(json!({ "ok": true, "cleared": true })).into_response()
}

async fn api_profile_get(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        let rust_cli = st.root.join("rust-host").join("target").join("release").join("avyvm.exe");
        let snippet = serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "avyvm-control": {
                    "command": rust_cli.to_string_lossy(),
                    "args": ["mcp", "--profile", st.profile_path.to_string_lossy()]
                }
            }
        }))?;
        Ok(json!({
            "ok": true,
            "profile_path": st.profile_path.to_string_lossy(),
            "profile": prof,
            "mcp_snippet": snippet,
            "mcp_tools": [
                { "name": "vm_status", "description": "Native Rust QMP + OpenSSH status check" },
                { "name": "vm_exec", "description": "Execute cmd/PowerShell inside AvyVM" },
                { "name": "vm_upload / vm_download", "description": "Transfer files via SCP" },
                { "name": "vm_screenshot", "description": "Zero-footprint QMP PNG framebuffer capture" },
                { "name": "vm_hid_type", "description": "Out-of-band QMP keyboard injection" },
                { "name": "vm_gui_launch", "description": "Launch Session 1 desktop apps (AVYHOOK, Brave, AvyWiperShield)" },
                { "name": "vm_snapshot", "description": "Synced QCOW2 + UEFI variable snapshots" },
                { "name": "vm_lifecycle", "description": "Start, clean stop, reboot, resume" },
                { "name": "vm_processes", "description": "List & inspect guest processes/DLLs/sockets" },
                { "name": "vm_re_triage", "description": "Fast Rust PE/entropy/SHA-256/strings triage" },
                { "name": "vm_benchmark", "description": "Run vm-audit, anti-debug-audit, Al-Khaser" }
            ]
        }))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

// ---------- API POST Handlers ----------
async fn api_heartbeat(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    st.touch();
    Json(json!({ "ok": true, "engine": "rust" })).into_response()
}

async fn api_shutdown(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    st.shutdown.store(true, Ordering::Relaxed);
    Json(json!({ "ok": true, "message": "AvyVM Rust Control Center shutting down." })).into_response()
}

async fn api_upload(State(st): State<Arc<AppState>>, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let fname_hdr = headers.get("X-Filename").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let subdir_hdr = headers.get("X-Dest-Subdir").and_then(|v| v.to_str().ok()).unwrap_or("Inbox").to_string();
    let clip_copy = headers.get("X-Clipboard-Copy").and_then(|v| v.to_str().ok()).unwrap_or("1") != "0";

    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let filename = sanitize_filename(&fname_hdr)?;
        let clean_sub = SshClient::validate_rel_path(&subdir_hdr)?;
        let prof = st.load_profile()?;
        let ssh = SshClient::new(prof.clone());
        let mut h = Sha256::new();
        h.update(&body);
        let sha = format!("{:x}", h.finalize());

        let root = prof.ai_work_dir.trim_end_matches('\\');
        let dest_dir = if clean_sub.is_empty() { root.to_string() } else { format!("{}\\{}", root, clean_sub) };
        let remote_path = format!("{}\\{}", dest_dir, filename);
        let _ = ssh.exec(&format!("New-Item -ItemType Directory -Force -Path '{}' | Out-Null", dest_dir.replace('\'', "''")), true, 15);

        let tmp = std::env::temp_dir().join(format!("avy_up_{}_{}", std::process::id(), filename));
        fs::write(&tmp, &body)?;
        let up_res = ssh.upload(&tmp, &remote_path, false);
        let _ = fs::remove_file(&tmp);
        up_res?;

        let mut staged = false;
        if clip_copy {
            if let Ok(r) = ssh.exec(&format!(r#"& "C:\Users\Alex\Tools\StealthVM\deskbridge.exe" --set-files "{}""#, remote_path), true, 8) {
                staged = r["ok"].as_bool().unwrap_or(false);
            }
        }
        Ok(json!({
            "ok": true,
            "filename": filename,
            "remote_path": remote_path,
            "size_bytes": body.len(),
            "sha256": sha,
            "clipboard_staged": staged
        }))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_lifecycle(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        let lc = VmLifecycle::new(prof, &st.root);
        match body["action"].as_str().unwrap_or("").to_ascii_lowercase().as_str() {
            "start" => lc.start(
                body["headless"].as_bool().unwrap_or(false),
                body["wait"].as_bool().unwrap_or(true),
                body["timeout"].as_u64().unwrap_or(120),
            ),
            "stop" => lc.stop(
                body["acpi"].as_bool().unwrap_or(true),
                body["wait"].as_bool().unwrap_or(true),
                body["timeout"].as_u64().unwrap_or(90),
            ),
            "reboot" => lc.reboot(body["raw_reset"].as_bool().unwrap_or(false)),
            "resume" => lc.resume(),
            other => anyhow::bail!("Unknown lifecycle action: {}", other),
        }
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_screenshot_save(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        let png = QmpClient::new(prof.qmp_port).screendump_png_bytes()?;
        let dir = downloads_dir();
        let _ = fs::create_dir_all(&dir);
        let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let out = dir.join(format!("vm-shot-{}.png", ts));
        fs::write(&out, &png)?;
        Ok(json!({ "ok": true, "path": out.to_string_lossy(), "size_bytes": png.len() }))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_hid_type(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        let qmp = QmpClient::new(prof.qmp_port);
        let mut out = json!({ "ok": true });
        if let Some(t) = body["text"].as_str() {
            if !t.is_empty() {
                out["typed"] = json!(qmp.type_text(t)?);
            }
        }
        if let Some(k) = body["key"].as_str() {
            if !k.is_empty() {
                out["key"] = qmp.send_key_combo(k)?;
            }
        }
        Ok(out)
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_hid_mouse(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        let qmp = QmpClient::new(prof.qmp_port);
        qmp.mouse_action(
            body["action"].as_str().unwrap_or("click"),
            body["x"].as_i64(),
            body["y"].as_i64(),
            body["button"].as_str().unwrap_or("left"),
            body["screen_width"].as_i64().unwrap_or(1920),
            body["screen_height"].as_i64().unwrap_or(1080),
            body["x2"].as_i64(),
            body["y2"].as_i64(),
            body["scroll_clicks"].as_i64().unwrap_or(3),
        )
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_gui_launch(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).gui_launch(
            body["target"].as_str().unwrap_or(""),
            body["args"].as_str().unwrap_or(""),
            body["workdir"].as_str().unwrap_or(""),
        )
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_ssh_shell(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        let cmd = format!(
            r#""{}" -p {} -i "{}" {}@{}"#,
            SshClient::ssh_bin(),
            prof.ssh_port,
            prof.ssh_key,
            prof.ssh_user,
            prof.ssh_host
        );
        let _ = Command::new("wt.exe")
            .args(["cmd.exe", "/k", &cmd])
            .spawn()
            .or_else(|_| Command::new("cmd.exe").args(["/k", &cmd]).spawn());
        Ok(json!({ "ok": true, "action": "ssh_shell_opened" }))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_exec(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).exec(
            body["command"].as_str().unwrap_or(""),
            body["powershell"].as_bool().unwrap_or(false),
            body["timeout"].as_u64().unwrap_or(60),
        )
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_ws_write(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).workspace_write(
            body["rel_path"].as_str().unwrap_or(""),
            body["content"].as_str().unwrap_or(""),
        )
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_ws_mkdir(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).workspace_mkdir(body["rel_path"].as_str().unwrap_or(""))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_ws_delete(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).workspace_delete(body["rel_path"].as_str().unwrap_or(""))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_download(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        let remote = body["remote_path"].as_str().unwrap_or("");
        let rec = body["recursive"].as_bool().unwrap_or(false);
        let dir = downloads_dir();
        let _ = fs::create_dir_all(&dir);
        let remote_norm = remote.replace('\\', "/");
        let name = Path::new(&remote_norm)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("downloaded.bin");
        let dst = dir.join(name);
        SshClient::new(prof).download(remote, &dst, rec)
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_clipboard_post(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let act = body["action"].as_str().unwrap_or("").to_ascii_lowercase();
        if act == "sync_start" {
            return Ok(json!({ "ok": true, "clipboard_sync": st.start_sync() }));
        }
        if act == "sync_stop" {
            return Ok(json!({ "ok": true, "clipboard_sync": st.stop_sync() }));
        }
        let prof = st.load_profile()?;
        let ssh = SshClient::new(prof.clone());
        let mut out = match act.as_str() {
            "set_vm" => ssh.set_vm_clipboard(body["text"].as_str().unwrap_or(""))?,
            "host_to_vm" => {
                let txt = read_host_clipboard_text().unwrap_or_default();
                ssh.set_vm_clipboard(&txt)?
            }
            "vm_to_host" => {
                let v = ssh.get_vm_clipboard()?;
                let txt = v["text"].as_str().unwrap_or("");
                write_host_clipboard_text(txt);
                json!({ "ok": true, "chars": txt.len() })
            }
            "qmp_type_host" => {
                let txt = read_host_clipboard_text().unwrap_or_default();
                let n = QmpClient::new(prof.qmp_port).type_text(&txt)?;
                json!({ "ok": true, "typed": n })
            }
            _ => ssh.get_vm_clipboard()?,
        };
        out["clipboard_sync"] = st.sync_status();
        Ok(out)
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_scyllahide_post(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).scyllahide_set(
            body["action"].as_str().unwrap_or("set"),
            body["profile"].as_str(),
            body.get("settings"),
        )
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_stealth_mode(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).stealth_mode(body["state"].as_str().unwrap_or("on"))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_debug_server_post(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).debug_server(
            body["action"].as_str().unwrap_or("status"),
            body["port"].as_u64().map(|p| p as u16),
        )
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_benchmark(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).run_benchmark(body["suite"].as_str().unwrap_or("vm-audit"))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_memory_dump(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        let dir = downloads_dir();
        let _ = fs::create_dir_all(&dir);
        let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let fname = body["filename"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(sanitize_filename)
            .transpose()?
            .unwrap_or_else(|| format!("vm-ram-{}.elf", ts));
        let out = dir.join(fname);
        QmpClient::new(prof.qmp_port).dump_guest_memory(
            &out,
            body["paging"].as_bool().unwrap_or(false),
            body["format"].as_str().unwrap_or("elf"),
        )?;
        Ok(json!({ "ok": true, "path": out.to_string_lossy() }))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_re_triage(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).guest_re_triage(
            body["path"].as_str().unwrap_or(""),
            body["max_strings"].as_u64().unwrap_or(40) as usize,
        )
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_debug_attach(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let prof = st.load_profile()?;
        SshClient::new(prof).debug_attach(
            body["pid"].as_u64().unwrap_or(0) as u32,
            body["cdb_cmd"].as_str().unwrap_or(".echo === MODULES ===; lm; ~* k 10; r; qd"),
            body["non_invasive"].as_bool().unwrap_or(true),
        )
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_snapshots_post(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let act = body["action"].as_str().unwrap_or("").to_ascii_lowercase();
        let name = body["name"].as_str().unwrap_or("").trim().to_string();
        let sm = SnapshotManager::from_root(&st.root);
        match act.as_str() {
            "take" => sm.take(&name),
            "restore" => sm.restore(&name),
            "delete" => sm.delete(&name),
            "stop_and_take" => {
                let prof = st.load_profile()?;
                let lc = VmLifecycle::new(prof, &st.root);
                let was_running = lc.power_state()["power_state"].as_str() == Some("running");
                if was_running {
                    lc.stop(true, true, 90)?;
                }
                let snap = sm.take(&name)?;
                let restarted = if was_running || body["restart"].as_bool().unwrap_or(true) {
                    Some(lc.start(false, true, 150)?)
                } else {
                    None
                };
                Ok(json!({ "ok": true, "action": "stop_and_take", "snapshot": snap, "restarted": restarted }))
            }
            other => anyhow::bail!("Unknown snapshot action: {}", other),
        }
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

async fn api_profile_post(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&headers, &st) { return r; }
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut prof = st.load_profile()?;
        if let Some(Map { .. }) = body["updates"].as_object() {
            prof.apply_updates(body["updates"].as_object().unwrap());
            prof.save(&st.profile_path)?;
        }
        Ok(json!({ "ok": true, "profile": prof }))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.into()),
    }
}

fn gen_token() -> String {
    let mut buf = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

fn open_chromeless_app(url: &str, root: &Path) {
    let candidates = [
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
        r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ];
    let prof_dir = root.join("control-center").join("app-profile");
    let _ = fs::create_dir_all(&prof_dir);
    for cand in candidates {
        if Path::new(cand).is_file() {
            let _ = Command::new(cand)
                .args([
                    &format!("--app={}", url),
                    &format!("--user-data-dir={}", prof_dir.to_string_lossy()),
                    "--window-size=1340,860",
                    "--no-first-run",
                    "--no-default-browser-check",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
            return;
        }
    }
    let _ = Command::new("cmd.exe")
        .args(["/c", "start", "", url])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let root = VmProfile::find_project_root();
    let profile_path = args.profile.unwrap_or_else(VmProfile::default_profile_path);
    let ui_dir = root.join("control-center").join("ui");
    let instance_file = root.join("control-center").join(".instance.json");

    if !args.server_only {
        if let Ok(raw) = fs::read_to_string(&instance_file) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let (Some(port), Some(url)) = (v["port"].as_u64(), v["url"].as_str()) {
                    if std::net::TcpStream::connect_timeout(
                        &SocketAddr::from(([127, 0, 0, 1], port as u16)),
                        Duration::from_millis(250),
                    )
                    .is_ok()
                    {
                        open_chromeless_app(url, &root);
                        return Ok(());
                    }
                }
            }
        }
    }

    let token = gen_token();
    let shutdown = Arc::new(AtomicBool::new(false));
    let state = Arc::new(AppState {
        root: root.clone(),
        ui_dir,
        profile_path,
        auth_token: token,
        auto_exit: !args.no_auto_exit,
        last_heartbeat: Mutex::new(Instant::now()),
        seen_client: AtomicBool::new(false),
        shutdown: shutdown.clone(),
        sync_handle: Mutex::new(None),
    });

    let app = Router::new()
        .route("/", get(serve_index))
        .route("/api/status", get(api_status))
        .route("/api/screenshot", get(api_screenshot))
        .route("/api/workspace", get(api_workspace))
        .route("/api/workspace/read", get(api_workspace_read))
        .route("/api/clipboard", get(api_clipboard_get).post(api_clipboard_post))
        .route("/api/scyllahide", get(api_scyllahide_get).post(api_scyllahide_post))
        .route("/api/debug-server", get(api_debug_server_get).post(api_debug_server_post))
        .route("/api/processes", get(api_processes))
        .route("/api/processes/inspect", get(api_processes_inspect))
        .route("/api/snapshots", get(api_snapshots_get).post(api_snapshots_post))
        .route("/api/agent-feed", get(api_agent_feed_get))
        .route("/api/agent-feed/clear", post(api_agent_feed_clear))
        .route("/api/profile", get(api_profile_get).post(api_profile_post))
        .route("/api/files/upload", post(api_upload).layer(DefaultBodyLimit::max(256 * 1024 * 1024)))
        .route("/api/heartbeat", post(api_heartbeat))
        .route("/api/shutdown", post(api_shutdown))
        .route("/api/lifecycle", post(api_lifecycle))
        .route("/api/screenshot/save", post(api_screenshot_save))
        .route("/api/hid/type", post(api_hid_type))
        .route("/api/hid/mouse", post(api_hid_mouse))
        .route("/api/gui/launch", post(api_gui_launch))
        .route("/api/ssh-shell", post(api_ssh_shell))
        .route("/api/exec", post(api_exec))
        .route("/api/workspace/write", post(api_ws_write))
        .route("/api/workspace/mkdir", post(api_ws_mkdir))
        .route("/api/workspace/delete", post(api_ws_delete))
        .route("/api/files/download", post(api_download))
        .route("/api/stealth-mode", post(api_stealth_mode))
        .route("/api/benchmark", post(api_benchmark))
        .route("/api/memory-dump", post(api_memory_dump))
        .route("/api/re/triage", post(api_re_triage))
        .route("/api/debug/attach", post(api_debug_attach))
        .route("/:file", get(serve_static))
        .with_state(state.clone());

    let listener = match tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], args.port))).await {
        Ok(l) => l,
        Err(_) => tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?,
    };
    let bound_port = listener.local_addr()?.port();
    let url = format!("http://127.0.0.1:{}/", bound_port);
    let _ = fs::write(
        &instance_file,
        serde_json::to_string_pretty(&json!({
            "port": bound_port,
            "pid": std::process::id(),
            "url": url,
            "engine": "rust"
        }))?,
    );
    println!("{}", json!({ "ok": true, "url": url, "port": bound_port, "engine": "rust" }));

    if !args.server_only {
        open_chromeless_app(&url, &root);
    }

    let st_watch = state.clone();
    let shutdown_signal = async move {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if st_watch.shutdown.load(Ordering::Relaxed) {
                break;
            }
            if st_watch.auto_exit && st_watch.seen_client.load(Ordering::Relaxed) {
                let elapsed = st_watch
                    .last_heartbeat
                    .lock()
                    .map(|t| t.elapsed())
                    .unwrap_or_default();
                if elapsed > Duration::from_secs(45) {
                    break;
                }
            }
        }
    };

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal)
        .await?;

    let _ = fs::remove_file(&instance_file);
    Ok(())
}
