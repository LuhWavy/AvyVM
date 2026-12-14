use crate::profile::VmProfile;
use crate::qmp::QmpClient;
use crate::snapshot::SnapshotManager;
use crate::ssh::SshClient;
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const DETACHED_PROCESS: u32 = 0x00000008;

pub struct VmLifecycle {
    pub profile: VmProfile,
    pub project_root: std::path::PathBuf,
}

impl VmLifecycle {
    pub fn new(profile: VmProfile, project_root: &Path) -> Self {
        Self {
            profile,
            project_root: project_root.to_path_buf(),
        }
    }

    pub fn power_state(&self) -> Value {
        let qmp = QmpClient::new(self.profile.qmp_port);
        if qmp.is_reachable() {
            if let Ok(st) = qmp.query_status() {
                let state = st["status"].as_str().unwrap_or("running");
                return json!({
                    "backend": "qemu",
                    "vm_name": self.profile.vm_name,
                    "power_state": state,
                    "qmp_reachable": true,
                    "qmp_status": st
                });
            }
        }
        let running = SnapshotManager::is_qemu_running();
        json!({
            "backend": "qemu",
            "vm_name": self.profile.vm_name,
            "power_state": if running { "running" } else { "poweroff" },
            "qmp_reachable": false
        })
    }

    pub fn full_status(&self, check_ssh: bool) -> Value {
        let pwr = self.power_state();
        let ssh = SshClient::new(self.profile.clone());
        let ssh_ok = if check_ssh { ssh.is_reachable() } else { false };
        json!({
            "ok": true,
            "backend": "qemu",
            "vm_name": self.profile.vm_name,
            "power_state": pwr["power_state"],
            "qmp": {
                "port": self.profile.qmp_port,
                "reachable": pwr["qmp_reachable"]
            },
            "ssh": {
                "host": self.profile.ssh_host,
                "port": self.profile.ssh_port,
                "user": self.profile.ssh_user,
                "reachable": ssh_ok
            }
        })
    }

    pub fn start(&self, headless: bool, wait_for_ssh: bool, wait_timeout_sec: u64) -> Result<Value> {
        let qmp = QmpClient::new(self.profile.qmp_port);
        if !qmp.is_reachable() && !SnapshotManager::is_qemu_running() {
            let launcher = if !self.profile.qemu_launcher.is_empty() {
                std::path::PathBuf::from(&self.profile.qemu_launcher)
            } else {
                self.project_root.join("windows-host").join("qemu").join("launch.py")
            };
            if !launcher.is_file() {
                bail!("QEMU launcher not found: {}", launcher.display());
            }
            let mut args = vec![
                launcher.to_string_lossy().into_owned(),
                "--qmp-port".into(), self.profile.qmp_port.to_string(),
                "--ssh-port".into(), self.profile.ssh_port.to_string(),
                "--debug-port".into(), self.profile.qemu_debug_port_forward.to_string(),
            ];
            if self.profile.qemu_memory_mb >= 2048 {
                args.push("--memory".into());
                args.push(self.profile.qemu_memory_mb.to_string());
            }
            if self.profile.qemu_stealth {
                args.push("--stealth".into());
            }
            if headless {
                args.push("--headless".into());
            }
            Command::new("pythonw.exe")
                .args(&args)
                .current_dir(launcher.parent().unwrap_or(&self.project_root))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
                .spawn()
                .or_else(|_| {
                    Command::new("python.exe")
                        .args(&args)
                        .current_dir(launcher.parent().unwrap_or(&self.project_root))
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
                        .spawn()
                })?;
        }

        let ssh = SshClient::new(self.profile.clone());
        let deadline = Instant::now() + Duration::from_secs(wait_timeout_sec.max(5));
        let mut ssh_ready = ssh.is_reachable();
        if wait_for_ssh {
            while Instant::now() < deadline {
                if ssh.is_reachable() {
                    ssh_ready = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(700));
            }
        }
        Ok(json!({
            "ok": true,
            "action": "start",
            "power_state": self.power_state()["power_state"],
            "ssh_reachable": ssh_ready
        }))
    }

    pub fn stop(&self, acpi: bool, wait: bool, wait_timeout_sec: u64) -> Result<Value> {
        let qmp = QmpClient::new(self.profile.qmp_port);
        if qmp.is_reachable() {
            if acpi {
                let _ = qmp.system_powerdown();
            } else {
                let _ = qmp.quit();
            }
        } else if !acpi && SnapshotManager::is_qemu_running() {
            let _ = Command::new("taskkill.exe")
                .args(["/IM", "qemu-system-x86_64.exe", "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }

        if wait {
            let deadline = Instant::now() + Duration::from_secs(wait_timeout_sec.max(5));
            while Instant::now() < deadline && SnapshotManager::is_qemu_running() {
                std::thread::sleep(Duration::from_millis(600));
            }
        }
        Ok(json!({
            "ok": true,
            "action": "stop",
            "acpi": acpi,
            "still_running": SnapshotManager::is_qemu_running()
        }))
    }

    pub fn reboot(&self, raw_reset: bool) -> Result<Value> {
        if raw_reset {
            let qmp = QmpClient::new(self.profile.qmp_port);
            qmp.system_reset()?;
            return Ok(json!({ "ok": true, "action": "reboot", "method": "qmp_reset" }));
        }
        self.stop(true, true, 90)?;
        let mut res = self.start(false, true, 120)?;
        res["action"] = json!("reboot");
        res["method"] = json!("clean_cold_cycle");
        Ok(res)
    }

    pub fn resume(&self) -> Result<Value> {
        let qmp = QmpClient::new(self.profile.qmp_port);
        qmp.cont()?;
        Ok(json!({ "ok": true, "action": "resume" }))
    }
}
