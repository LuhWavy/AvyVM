//! Native Rust JSON-RPC 2.0 MCP Server (stdio) for AvyVM.
//! Replaces vm_mcp_server.py with zero Python startup overhead.
use anyhow::Result;
use avyvm_core::lifecycle::VmLifecycle;
use avyvm_core::profile::VmProfile;
use avyvm_core::qmp::QmpClient;
use avyvm_core::snapshot::SnapshotManager;
use avyvm_core::ssh::SshClient;
use avyvm_core::triage::triage_local_file;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

pub fn tools_list() -> Value {
    json!([
        {
            "name": "vm_status",
            "description": "Query AvyVM QEMU power state, QMP reachability, and OpenSSH connectivity.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "vm_exec",
            "description": "Execute a cmd or PowerShell command inside the Windows guest VM via SSH.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": { "type": "string" },
                    "powershell": { "type": "boolean" },
                    "timeout": { "type": "integer" }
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
            "description": "Send out-of-band QMP keyboard text and/or key combos (e.g. ctrl+v, win+r).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string" },
                    "key": { "type": "string" }
                }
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
        }
    ])
}

fn dispatch_tool(name: &str, args: &Value, profile: &VmProfile, root: &Path) -> Result<Value> {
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
            ssh.exec(cmd, ps, to)
        }
        "vm_upload" => {
            let lp = PathBuf::from(args["local_path"].as_str().unwrap_or(""));
            let rp = args["remote_path"].as_str().unwrap_or("");
            let rec = args["recursive"].as_bool().unwrap_or(false);
            ssh.upload(&lp, rp, rec)
        }
        "vm_download" => {
            let rp = args["remote_path"].as_str().unwrap_or("");
            let lp = PathBuf::from(args["local_path"].as_str().unwrap_or(""));
            let rec = args["recursive"].as_bool().unwrap_or(false);
            ssh.download(rp, &lp, rec)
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
        other => anyhow::bail!("Unknown MCP tool: {}", other),
    }
}

pub fn run_mcp_stdio(profile_path: &Path, root: &Path) -> Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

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
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req["method"].as_str().unwrap_or("");

        let resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "avyvm-rust-mcp", "version": "2.0.0" }
                }
            }),
            "notifications/initialized" => continue,
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tools_list() }
            }),
            "tools/call" => {
                let name = req["params"]["name"].as_str().unwrap_or("");
                let args = &req["params"]["arguments"];
                let profile = VmProfile::load(profile_path).unwrap_or_else(|_| VmProfile::load(&VmProfile::default_profile_path()).unwrap());
                match dispatch_tool(name, args, &profile, root) {
                    Ok(val) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap_or_default() }]
                        }
                    }),
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{ "type": "text", "text": format!("Error: {}", e) }]
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {}", method) }
            }),
        };

        writeln!(stdout, "{}", resp)?;
        stdout.flush()?;
    }
    Ok(())
}
