//! Native Rust JSON-RPC 2.0 MCP Server (stdio) for AvyVM.
//! Automatically streams live tool telemetry into `control-center/.agent_events.jsonl`
//! so Antigravity, OpenCode, Codex, Claude, or any MCP agent can be watched in real time.
use anyhow::Result;
use avyvm_core::lifecycle::VmLifecycle;
use avyvm_core::profile::VmProfile;
use avyvm_core::qmp::QmpClient;
use avyvm_core::snapshot::SnapshotManager;
use avyvm_core::ssh::SshClient;
use avyvm_core::telemetry::{
    emit_event, extract_result_preview, make_call_id, normalize_agent_name, now_label, now_ms,
    truncate_preview, AgentEvent,
};
use avyvm_core::triage::triage_local_file;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

pub fn tools_list() -> Value {
    json!([
        {
            "name": "vm_status",
            "description": "Query AvyVM QEMU power state, QMP reachability, and OpenSSH connectivity.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "vm_exec",
            "description": "Execute a cmd or PowerShell command inside the Windows guest VM via SSH. Enforces a hard timeout (default 60s, max 600s) and supports MCP cancellation. Tip: to launch background/GUI processes without holding SSH pipes open, use vm_gui_launch or redirect output.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": { "type": "string" },
                    "powershell": { "type": "boolean" },
                    "timeout": { "type": "integer", "description": "Hard execution timeout in seconds (3-600, default 60)." }
                },
                "required": ["command"]
            }
        },
        {
            "name": "vm_upload",
            "description": "Upload a local file or folder to the guest VM over SCP.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "local_path": { "type": "string" },
                    "remote_path": { "type": "string" },
                    "recursive": { "type": "boolean" }
                },
                "required": ["local_path", "remote_path"]
            }
        },
        {
            "name": "vm_download",
            "description": "Download a file or folder from the guest VM to the host over SCP.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "remote_path": { "type": "string" },
                    "local_path": { "type": "string" },
                    "recursive": { "type": "boolean" }
                },
                "required": ["remote_path", "local_path"]
            }
        },
        {
            "name": "vm_screenshot",
            "description": "Capture a zero-footprint QMP framebuffer screenshot as PNG.",
            "inputSchema": {
                "type": "object",
                "properties": { "output_path": { "type": "string" } },
                "required": ["output_path"]
            }
        },
        {
            "name": "vm_hid_type",
            "description": "Send out-of-band QMP keyboard text and/or key combos (e.g. ctrl+v, win+r, f9).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string" },
                    "key": { "type": "string" }
                }
            }
        },
        {
            "name": "vm_hid_mouse",
            "description": "Send out-of-band QMP mouse actions (click, double_click, right_click, move, drag, scroll).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["click", "double_click", "right_click", "move", "drag", "scroll"] },
                    "x": { "type": "integer" },
                    "y": { "type": "integer" },
                    "x2": { "type": "integer" },
                    "y2": { "type": "integer" },
                    "button": { "type": "string" },
                    "scroll_clicks": { "type": "integer" }
                },
                "required": ["action"]
            }
        },
        {
            "name": "vm_gui_launch",
            "description": "Launch an app in the guest interactive Session 1 desktop (avyhook, brave, wipershield, or exe path).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string" },
                    "args": { "type": "string" },
                    "workdir": { "type": "string" }
                },
                "required": ["target"]
            }
        },
        {
            "name": "vm_snapshot",
            "description": "List, take, restore, or delete synced QCOW2 + UEFI variable snapshots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "take", "restore", "delete"] },
                    "name": { "type": "string" }
                },
                "required": ["action"]
            }
        },
        {
            "name": "vm_lifecycle",
            "description": "Start, stop, reboot, or resume AvyVM.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["start", "stop", "reboot", "resume"] },
                    "acpi": { "type": "boolean" }
                },
                "required": ["action"]
            }
        },
        {
            "name": "vm_processes",
            "description": "List live guest processes (with optional name filter) or inspect a PID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filter": { "type": "string" },
                    "inspect_target": { "type": "string" }
                }
            }
        },
        {
            "name": "vm_re_triage",
            "description": "Run fast static PE/entropy/SHA-256/strings triage on a guest or local binary.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "local": { "type": "boolean" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "vm_benchmark",
            "description": "Run stealth/anti-debug benchmark suite inside AvyVM (vm-audit, anti-debug-audit, al-khaser-dbg, al-khaser-all).",
            "inputSchema": {
                "type": "object",
                "properties": { "suite": { "type": "string" } },
                "required": ["suite"]
            }
        },
        {
            "name": "vm_agent_note",
            "description": "Post a live status note or milestone to the AvyVM Control Center AI Live Monitor.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message": { "type": "string" }
                },
                "required": ["message"]
            }
        }
    ])
}

fn summarize_call(name: &str, args: &Value) -> (String, Option<[i64; 2]>) {
    match name {
        "vm_exec" => {
            let cmd = args["command"].as_str().unwrap_or("");
            let prefix = if args["powershell"].as_bool().unwrap_or(false) { "ps> " } else { "cmd> " };
            (format!("{}{}", prefix, truncate_preview(cmd, 110)), None)
        }
        "vm_upload" => (
            format!(
                "{} -> {}",
                args["local_path"].as_str().unwrap_or(""),
                args["remote_path"].as_str().unwrap_or("")
            ),
            None,
        ),
        "vm_download" => (
            format!(
                "{} -> {}",
                args["remote_path"].as_str().unwrap_or(""),
                args["local_path"].as_str().unwrap_or("")
            ),
            None,
        ),
        "vm_screenshot" => (
            format!("capture {}", args["output_path"].as_str().unwrap_or("vm-shot.png")),
            None,
        ),
        "vm_hid_type" => {
            let mut parts = Vec::new();
            if let Some(t) = args["text"].as_str() {
                if !t.is_empty() {
                    parts.push(format!("type \"{}\"", truncate_preview(t, 48)));
                }
            }
            if let Some(k) = args["key"].as_str() {
                if !k.is_empty() {
                    parts.push(format!("key [{}]", k));
                }
            }
            (if parts.is_empty() { "hid_type".into() } else { parts.join(" + ") }, None)
        }
        "vm_hid_mouse" => {
            let act = args["action"].as_str().unwrap_or("click");
            let coords = match (args["x"].as_i64(), args["y"].as_i64()) {
                (Some(x), Some(y)) => Some([x, y]),
                _ => None,
            };
            let label = if let Some([x, y]) = coords {
                format!("{} @ ({}, {})", act, x, y)
            } else {
                act.to_string()
            };
            (label, coords)
        }
        "vm_gui_launch" => (
            format!(
                "launch {} {}",
                args["target"].as_str().unwrap_or(""),
                truncate_preview(args["args"].as_str().unwrap_or(""), 50)
            )
            .trim()
            .to_string(),
            None,
        ),
        "vm_snapshot" => (
            format!(
                "{} {}",
                args["action"].as_str().unwrap_or("list"),
                args["name"].as_str().unwrap_or("")
            )
            .trim()
            .to_string(),
            None,
        ),
        "vm_lifecycle" => (args["action"].as_str().unwrap_or("start").to_string(), None),
        "vm_processes" => {
            if let Some(t) = args["inspect_target"].as_str() {
                if !t.is_empty() {
                    return (format!("inspect {}", t), None);
                }
            }
            let f = args["filter"].as_str().unwrap_or("");
            (if f.is_empty() { "list processes".into() } else { format!("filter '{}'", f) }, None)
        }
        "vm_re_triage" => (format!("triage {}", args["path"].as_str().unwrap_or("")), None),
        "vm_benchmark" => (format!("suite {}", args["suite"].as_str().unwrap_or("vm-audit")), None),
        "vm_agent_note" => (truncate_preview(args["message"].as_str().unwrap_or(""), 120), None),
        _ => (name.to_string(), None),
    }
}

fn dispatch_tool(
    name: &str,
    args: &Value,
    profile: &VmProfile,
    root: &Path,
    cancel: &Arc<AtomicBool>,
) -> Result<Value> {
    let ssh = SshClient::new(profile.clone());
    let qmp = QmpClient::new(profile.qmp_port);
    let lc = VmLifecycle::new(profile.clone(), root);
    let snaps = SnapshotManager::from_root(root);

    match name {
        "vm_status" => Ok(lc.full_status(true)),
        "vm_exec" => {
            let cmd = args["command"].as_str().unwrap_or("");
            let ps = args["powershell"].as_bool().unwrap_or(false);
            let to = args["timeout"].as_u64().unwrap_or(60);
            ssh.exec_cancellable(cmd, ps, to, Some(cancel))
        }
        "vm_upload" => {
            let lp = PathBuf::from(args["local_path"].as_str().unwrap_or(""));
            let rp = args["remote_path"].as_str().unwrap_or("");
            let rec = args["recursive"].as_bool().unwrap_or(false);
            ssh.upload_cancellable(&lp, rp, rec, Some(cancel))
        }
        "vm_download" => {
            let rp = args["remote_path"].as_str().unwrap_or("");
            let lp = PathBuf::from(args["local_path"].as_str().unwrap_or(""));
            let rec = args["recursive"].as_bool().unwrap_or(false);
            ssh.download_cancellable(rp, &lp, rec, Some(cancel))
        }
        "vm_screenshot" => {
            let out = PathBuf::from(args["output_path"].as_str().unwrap_or("vm-shot.png"));
            let png = qmp.screendump_png_bytes()?;
            std::fs::write(&out, &png)?;
            Ok(json!({ "ok": true, "path": out.to_string_lossy(), "bytes": png.len() }))
        }
        "vm_hid_type" => {
            let mut res = json!({ "ok": true });
            if let Some(t) = args["text"].as_str() {
                res["typed_chars"] = json!(qmp.type_text(t)?);
            }
            if let Some(k) = args["key"].as_str() {
                res["key"] = qmp.send_key_combo(k)?;
            }
            Ok(res)
        }
        "vm_hid_mouse" => qmp.mouse_action(
            args["action"].as_str().unwrap_or("click"),
            args["x"].as_i64(),
            args["y"].as_i64(),
            args["button"].as_str().unwrap_or("left"),
            1920,
            1080,
            args["x2"].as_i64(),
            args["y2"].as_i64(),
            args["scroll_clicks"].as_i64().unwrap_or(3),
        ),
        "vm_gui_launch" => {
            let tgt = args["target"].as_str().unwrap_or("");
            let a = args["args"].as_str().unwrap_or("");
            let wd = args["workdir"].as_str().unwrap_or("");
            ssh.gui_launch(tgt, a, wd)
        }
        "vm_snapshot" => match args["action"].as_str().unwrap_or("list") {
            "take" => snaps.take(args["name"].as_str().unwrap_or("")),
            "restore" => snaps.restore(args["name"].as_str().unwrap_or("")),
            "delete" => snaps.delete(args["name"].as_str().unwrap_or("")),
            _ => snaps.list(),
        },
        "vm_lifecycle" => match args["action"].as_str().unwrap_or("start") {
            "stop" => lc.stop(args["acpi"].as_bool().unwrap_or(true), true, 90),
            "reboot" => lc.reboot(false),
            "resume" => lc.resume(),
            _ => lc.start(false, true, 120),
        },
        "vm_processes" => {
            if let Some(tgt) = args["inspect_target"].as_str() {
                if !tgt.is_empty() {
                    return ssh.proc_inspect(tgt);
                }
            }
            ssh.proc_list(args["filter"].as_str().unwrap_or(""))
        }
        "vm_re_triage" => {
            let p = args["path"].as_str().unwrap_or("");
            if args["local"].as_bool().unwrap_or(false) {
                Ok(serde_json::to_value(triage_local_file(Path::new(p), 50)?)?)
            } else {
                ssh.guest_re_triage(p, 50)
            }
        }
        "vm_benchmark" => ssh.run_benchmark(args["suite"].as_str().unwrap_or("vm-audit")),
        "vm_agent_note" => Ok(json!({ "ok": true, "message": args["message"].as_str().unwrap_or("") })),
        other => anyhow::bail!("Unknown MCP tool: {}", other),
    }
}

fn write_json_line(out: &Arc<Mutex<io::Stdout>>, resp: &Value) {
    if let Ok(mut guard) = out.lock() {
        let _ = writeln!(guard, "{}", resp);
        let _ = guard.flush();
    }
}

fn id_key(id: &Value) -> String {
    id.to_string()
}

pub fn run_mcp_stdio(profile_path: &Path, root: &Path, agent_override: Option<&str>) -> Result<()> {
    let stdin = io::stdin();
    let stdout = Arc::new(Mutex::new(io::stdout()));
    let active: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut agent_name = normalize_agent_name(agent_override.unwrap_or(""));

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) if !l.trim().is_empty() => l,
            Ok(_) => continue,
            Err(_) => break,
        };
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let has_id = req.get("id").map(|v| !v.is_null()).unwrap_or(false);
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req["method"].as_str().unwrap_or("");

        match method {
            "initialize" => {
                if agent_override.is_none() {
                    if let Some(cname) = req["params"]["clientInfo"]["name"].as_str() {
                        agent_name = normalize_agent_name(cname);
                    }
                }
                emit_event(
                    root,
                    &AgentEvent {
                        id: make_call_id("connect"),
                        ts_ms: now_ms(),
                        ts_label: now_label(),
                        agent: agent_name.clone(),
                        phase: "connected".into(),
                        tool: "mcp_init".into(),
                        summary: format!("{} connected to AvyVM MCP", agent_name),
                        duration_ms: Some(0),
                        ok: Some(true),
                        preview: None,
                        coords: None,
                    },
                );
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "avyvm-rust-mcp", "version": "2.1.0" }
                    }
                });
                write_json_line(&stdout, &resp);
            }
            "notifications/initialized" => continue,
            "notifications/cancelled" => {
                if let Some(req_id) = req["params"].get("requestId") {
                    let key = id_key(req_id);
                    if let Ok(map) = active.lock() {
                        if let Some(flag) = map.get(&key) {
                            flag.store(true, Ordering::Relaxed);
                        }
                    }
                }
                continue;
            }
            "ping" => {
                if has_id {
                    write_json_line(&stdout, &json!({ "jsonrpc": "2.0", "id": id, "result": {} }));
                }
            }
            "tools/list" => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "tools": tools_list() }
                });
                write_json_line(&stdout, &resp);
            }
            "tools/call" => {
                let name = req["params"]["name"].as_str().unwrap_or("").to_string();
                let args = req["params"]["arguments"].clone();
                let req_id_key = id_key(&id);
                let cancel_flag = Arc::new(AtomicBool::new(false));
                if let Ok(mut map) = active.lock() {
                    map.insert(req_id_key.clone(), Arc::clone(&cancel_flag));
                }

                let out_ref = Arc::clone(&stdout);
                let active_ref = Arc::clone(&active);
                let prof_path = profile_path.to_path_buf();
                let root_buf = root.to_path_buf();
                let agent_cl = agent_name.clone();

                thread::spawn(move || {
                    let call_id = make_call_id(&name);
                    let (summary, coords) = summarize_call(&name, &args);
                    let started = Instant::now();

                    if name == "vm_agent_note" {
                        emit_event(
                            &root_buf,
                            &AgentEvent {
                                id: call_id.clone(),
                                ts_ms: now_ms(),
                                ts_label: now_label(),
                                agent: agent_cl.clone(),
                                phase: "note".into(),
                                tool: name.clone(),
                                summary: summary.clone(),
                                duration_ms: Some(0),
                                ok: Some(true),
                                preview: None,
                                coords: None,
                            },
                        );
                    } else {
                        emit_event(
                            &root_buf,
                            &AgentEvent {
                                id: call_id.clone(),
                                ts_ms: now_ms(),
                                ts_label: now_label(),
                                agent: agent_cl.clone(),
                                phase: "start".into(),
                                tool: name.clone(),
                                summary: summary.clone(),
                                duration_ms: None,
                                ok: None,
                                preview: None,
                                coords,
                            },
                        );
                    }

                    let profile = VmProfile::load(&prof_path)
                        .unwrap_or_else(|_| VmProfile::load(&VmProfile::default_profile_path()).unwrap());
                    let resp = match dispatch_tool(&name, &args, &profile, &root_buf, &cancel_flag) {
                        Ok(val) => {
                            let dur = started.elapsed().as_millis() as u64;
                            let is_ok = val["ok"].as_bool().unwrap_or(true);
                            if name != "vm_agent_note" {
                                emit_event(
                                    &root_buf,
                                    &AgentEvent {
                                        id: call_id,
                                        ts_ms: now_ms(),
                                        ts_label: now_label(),
                                        agent: agent_cl,
                                        phase: if is_ok { "done".into() } else { "error".into() },
                                        tool: name,
                                        summary,
                                        duration_ms: Some(dur),
                                        ok: Some(is_ok),
                                        preview: extract_result_preview(&val),
                                        coords,
                                    },
                                );
                            }
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap_or_default() }]
                                }
                            })
                        }
                        Err(e) => {
                            let dur = started.elapsed().as_millis() as u64;
                            emit_event(
                                &root_buf,
                                &AgentEvent {
                                    id: call_id,
                                    ts_ms: now_ms(),
                                    ts_label: now_label(),
                                    agent: agent_cl,
                                    phase: "error".into(),
                                    tool: name,
                                    summary,
                                    duration_ms: Some(dur),
                                    ok: Some(false),
                                    preview: Some(truncate_preview(&e.to_string(), 320)),
                                    coords,
                                },
                            );
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "isError": true,
                                    "content": [{ "type": "text", "text": format!("Error: {}", e) }]
                                }
                            })
                        }
                    };

                    if let Ok(mut map) = active_ref.lock() {
                        map.remove(&req_id_key);
                    }
                    write_json_line(&out_ref, &resp);
                });
            }
            _ => {
                // Per JSON-RPC 2.0, never reply to notifications (messages without an id)
                if has_id {
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("Method not found: {}", method) }
                    });
                    write_json_line(&stdout, &resp);
                }
            }
        }
    }

    // Cancel any in-flight tool calls when stdin closes
    if let Ok(map) = active.lock() {
        for flag in map.values() {
            flag.store(true, Ordering::Relaxed);
        }
    }
    Ok(())
}
