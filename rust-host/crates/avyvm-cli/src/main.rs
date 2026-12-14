mod mcp;

use anyhow::Result;
use avyvm_core::lifecycle::VmLifecycle;
use avyvm_core::profile::VmProfile;
use avyvm_core::qmp::QmpClient;
use avyvm_core::snapshot::SnapshotManager;
use avyvm_core::ssh::SshClient;
use avyvm_core::sync::run_sync_daemon;
use avyvm_core::triage::triage_local_file;
use clap::{Parser, Subcommand};
use serde_json::json;
use std::path::PathBuf;
use std::sync::{atomic::AtomicBool, Arc};

#[derive(Parser)]
#[command(name = "avyvm", version, about = "AvyVM Native Rust CLI, Sync Daemon & MCP Server")]
struct Cli {
    #[arg(long, global = true)]
    profile: Option<PathBuf>,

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
    Sync,
    /// Run the native Rust JSON-RPC 2.0 MCP Server on stdio
    Mcp,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let root = VmProfile::find_project_root();
    let profile_path = cli.profile.unwrap_or_else(VmProfile::default_profile_path);
    let profile = VmProfile::load(&profile_path)?;

    let out = match cli.command {
        Commands::Status => {
            let lc = VmLifecycle::new(profile, &root);
            lc.full_status(true)
        }
        Commands::Start { headless, no_wait } => {
            let lc = VmLifecycle::new(profile, &root);
            lc.start(headless, !no_wait, 120)?
        }
        Commands::Stop { force } => {
            let lc = VmLifecycle::new(profile, &root);
            lc.stop(!force, true, 90)?
        }
        Commands::Reboot => {
            let lc = VmLifecycle::new(profile, &root);
            lc.reboot(false)?
        }
        Commands::Exec { ps, timeout, command } => {
            let ssh = SshClient::new(profile);
            ssh.exec(&command, ps, timeout)?
        }
        Commands::Upload { recursive, local_path, remote_path } => {
            let ssh = SshClient::new(profile);
            ssh.upload(&local_path, &remote_path, recursive)?
        }
        Commands::Download { recursive, remote_path, local_path } => {
            let ssh = SshClient::new(profile);
            ssh.download(&remote_path, &local_path, recursive)?
        }
        Commands::Screenshot { output_path } => {
            let qmp = QmpClient::new(profile.qmp_port);
            let png = qmp.screendump_png_bytes()?;
            std::fs::write(&output_path, &png)?;
            json!({ "ok": true, "path": output_path.to_string_lossy(), "bytes": png.len() })
        }
        Commands::GuiLaunch { target, args } => {
            let ssh = SshClient::new(profile);
            ssh.gui_launch(&target, &args, "")?
        }
        Commands::Snapshot { action, name } => {
            let sm = SnapshotManager::from_root(&root);
            match action.as_str() {
                "take" => sm.take(name.as_deref().unwrap_or(""))?,
                "restore" => sm.restore(name.as_deref().unwrap_or(""))?,
                "delete" => sm.delete(name.as_deref().unwrap_or(""))?,
                _ => sm.list()?,
            }
        }
        Commands::Triage { path, max_strings } => {
            serde_json::to_value(triage_local_file(&path, max_strings)?)?
        }
        Commands::Sync => {
            let stop = Arc::new(AtomicBool::new(false));
            run_sync_daemon(profile, root, stop)?;
            return Ok(());
        }
        Commands::Mcp => {
            mcp::run_mcp_stdio(&profile_path, &root)?;
            return Ok(());
        }
    };

    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
