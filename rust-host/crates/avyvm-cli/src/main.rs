mod mcp;

use anyhow::Result;
use avyvm_core::lifecycle::VmLifecycle;
use avyvm_core::profile::VmProfile;
use avyvm_core::qmp::QmpClient;
use avyvm_core::snapshot::SnapshotManager;
use avyvm_core::ssh::SshClient;
use avyvm_core::sync::run_sync_daemon;
use avyvm_core::telemetry::{
    emit_event, extract_result_preview, make_call_id, normalize_agent_name, now_label, now_ms,
    truncate_preview, AgentEvent,
};
use avyvm_core::triage::triage_local_file;
use clap::{Parser, Subcommand};
use serde_json::json;
use std::path::PathBuf;
use std::sync::{atomic::AtomicBool, Arc};
use std::time::Instant;

#[derive(Parser)]
#[command(name = "avyvm", version, about = "AvyVM Native Rust CLI, Sync Daemon & MCP Server")]
struct Cli {
    #[arg(long, global = true)]
    profile: Option<PathBuf>,

    /// Optional agent identity for live Control Center feed (e.g. Antigravity, OpenCode, Codex)
    #[arg(long, global = true)]
    agent: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Query VM power state, QMP, and OpenSSH status
    Status,
    /// Start AvyVM
    Start {
        #[arg(long)]
        headless: bool,
        #[arg(long)]
        no_wait: bool,
    },
    /// Stop AvyVM (ACPI by default, or --force)
    Stop {
        #[arg(long)]
        force: bool,
    },
    /// Clean cold reboot
    Reboot,
    /// Execute a command inside the guest VM via SSH
    Exec {
        #[arg(long)]
        ps: bool,
        #[arg(long, default_value_t = 60)]
        timeout: u64,
        command: String,
    },
    /// Upload a host file or folder into the guest VM
    Upload {
        #[arg(short, long)]
        recursive: bool,
        local_path: PathBuf,
        remote_path: String,
    },
    /// Download a guest file or folder to the host
    Download {
        #[arg(short, long)]
        recursive: bool,
        remote_path: String,
        local_path: PathBuf,
    },
    /// Capture a QMP PNG screenshot
    Screenshot {
        output_path: PathBuf,
    },
    /// Launch an interactive Session 1 app in the guest
    GuiLaunch {
        target: String,
        #[arg(long, default_value = "")]
        args: String,
    },
    /// Manage synced QCOW2 + UEFI snapshots (list|take|restore|delete)
    Snapshot {
        action: String,
        name: Option<String>,
    },
    /// Blazing-fast pure-Rust local PE / entropy / SHA-256 / string triage
    Triage {
        path: PathBuf,
        #[arg(long, default_value_t = 60)]
        max_strings: usize,
    },
    /// Run the native Rust Host <-> VM clipboard & drop-folder sync daemon
    Sync {
        #[arg(long)]
        watch_pid: Option<u32>,
    },
    /// Run the native Rust JSON-RPC 2.0 MCP Server on stdio
    Mcp,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let root = VmProfile::find_project_root();
    let profile_path = cli.profile.unwrap_or_else(VmProfile::default_profile_path);
    let profile = VmProfile::load(&profile_path)?;

    if let Commands::Sync { watch_pid } = cli.command {
        let stop = Arc::new(AtomicBool::new(false));
        if let Some(pid) = watch_pid {
            let stop_watch = stop.clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(2));
                let out = std::process::Command::new("tasklist")
                    .args(["/FI", &format!("PID eq {}", pid), "/NH"])
                    .output();
                if let Ok(o) = out {
                    let s = String::from_utf8_lossy(&o.stdout);
                    if !s.contains(&pid.to_string()) {
                        stop_watch.store(true, std::sync::atomic::Ordering::Relaxed);
                        break;
                    }
                }
            });
        }
        run_sync_daemon(profile, root, stop)?;
        return Ok(());
    }
    if matches!(cli.command, Commands::Mcp) {
        mcp::run_mcp_stdio(&profile_path, &root, cli.agent.as_deref())?;
        return Ok(());
    }

    let agent_name = normalize_agent_name(cli.agent.as_deref().unwrap_or(""));
    let (tool_name, summary): (&str, String) = match &cli.command {
        Commands::Status => ("vm_status", "status check".into()),
        Commands::Start { headless, .. } => ("vm_lifecycle", if *headless { "start (headless)".into() } else { "start".into() }),
        Commands::Stop { force } => ("vm_lifecycle", if *force { "force stop".into() } else { "stop".into() }),
        Commands::Reboot => ("vm_lifecycle", "reboot".into()),
        Commands::Exec { ps, command, .. } => ("vm_exec", format!("{}{}", if *ps { "ps> " } else { "cmd> " }, truncate_preview(command, 100))),
        Commands::Upload { local_path, remote_path, .. } => ("vm_upload", format!("{} -> {}", local_path.display(), remote_path)),
        Commands::Download { remote_path, local_path, .. } => ("vm_download", format!("{} -> {}", remote_path, local_path.display())),
        Commands::Screenshot { output_path } => ("vm_screenshot", format!("capture {}", output_path.display())),
        Commands::GuiLaunch { target, args } => ("vm_gui_launch", format!("launch {} {}", target, args).trim().to_string()),
        Commands::Snapshot { action, name } => ("vm_snapshot", format!("{} {}", action, name.as_deref().unwrap_or("")).trim().to_string()),
        Commands::Triage { path, .. } => ("vm_re_triage", format!("triage {}", path.display())),
        Commands::Sync { .. } | Commands::Mcp => unreachable!(),
    };

    let track_event = !matches!(cli.command, Commands::Status);
    let call_id = make_call_id(tool_name);
    let started = Instant::now();
    if track_event {
        emit_event(
            &root,
            &AgentEvent {
                id: call_id.clone(),
                ts_ms: now_ms(),
                ts_label: now_label(),
                agent: agent_name.clone(),
                phase: "start".into(),
                tool: tool_name.into(),
                summary: summary.clone(),
                duration_ms: None,
                ok: None,
                preview: None,
                coords: None,
            },
        );
    }

    let exec_res: Result<serde_json::Value> = (|| match cli.command {
        Commands::Status => {
            let lc = VmLifecycle::new(profile, &root);
            Ok(lc.full_status(true))
        }
        Commands::Start { headless, no_wait } => {
            let lc = VmLifecycle::new(profile, &root);
            lc.start(headless, !no_wait, 120)
        }
        Commands::Stop { force } => {
            let lc = VmLifecycle::new(profile, &root);
            lc.stop(!force, true, 90)
        }
        Commands::Reboot => {
            let lc = VmLifecycle::new(profile, &root);
            lc.reboot(false)
        }
        Commands::Exec { ps, timeout, command } => {
            let ssh = SshClient::new(profile);
            ssh.exec(&command, ps, timeout)
        }
        Commands::Upload { recursive, local_path, remote_path } => {
            let ssh = SshClient::new(profile);
            ssh.upload(&local_path, &remote_path, recursive)
        }
        Commands::Download { recursive, remote_path, local_path } => {
            let ssh = SshClient::new(profile);
            ssh.download(&remote_path, &local_path, recursive)
        }
        Commands::Screenshot { output_path } => {
            let qmp = QmpClient::new(profile.qmp_port);
            let png = qmp.screendump_png_bytes()?;
            std::fs::write(&output_path, &png)?;
            Ok(json!({ "ok": true, "path": output_path.to_string_lossy(), "bytes": png.len() }))
        }
        Commands::GuiLaunch { target, args } => {
            let ssh = SshClient::new(profile);
            ssh.gui_launch(&target, &args, "")
        }
        Commands::Snapshot { action, name } => {
            let sm = SnapshotManager::from_root(&root);
            match action.as_str() {
                "take" => sm.take(name.as_deref().unwrap_or("")),
                "restore" => sm.restore(name.as_deref().unwrap_or("")),
                "delete" => sm.delete(name.as_deref().unwrap_or("")),
                _ => sm.list(),
            }
        }
        Commands::Triage { path, max_strings } => {
            Ok(serde_json::to_value(triage_local_file(&path, max_strings)?)?)
        }
        Commands::Sync { .. } | Commands::Mcp => unreachable!(),
    })();

    let dur = started.elapsed().as_millis() as u64;
    match exec_res {
        Ok(out) => {
            if track_event {
                let is_ok = out["ok"].as_bool().unwrap_or(true);
                emit_event(
                    &root,
                    &AgentEvent {
                        id: call_id,
                        ts_ms: now_ms(),
                        ts_label: now_label(),
                        agent: agent_name,
                        phase: if is_ok { "done".into() } else { "error".into() },
                        tool: tool_name.into(),
                        summary,
                        duration_ms: Some(dur),
                        ok: Some(is_ok),
                        preview: extract_result_preview(&out),
                        coords: None,
                    },
                );
            }
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        Err(e) => {
            if track_event {
                emit_event(
                    &root,
                    &AgentEvent {
                        id: call_id,
                        ts_ms: now_ms(),
                        ts_label: now_label(),
                        agent: agent_name,
                        phase: "error".into(),
                        tool: tool_name.into(),
                        summary,
                        duration_ms: Some(dur),
                        ok: Some(false),
                        preview: Some(truncate_preview(&e.to_string(), 320)),
                        coords: None,
                    },
                );
            }
            Err(e)
        }
    }
}
