use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotEntry {
    pub id: String,
    pub name: String,
    pub vm_size: String,
    pub date: String,
    pub vm_clock: String,
    pub vars_synced: bool,
}

pub struct SnapshotManager {
    qemu_dir: PathBuf,
}

impl SnapshotManager {
    pub fn from_root(project_root: &Path) -> Self {
        Self {
            qemu_dir: project_root.join("windows-host").join("qemu"),
        }
    }

    fn resolve_qemu_img(&self) -> Result<PathBuf> {
        let p1 = self
            .qemu_dir
            .parent()
            .unwrap_or(&self.qemu_dir)
            .join("qemu-native")
            .join("runtime-11.1.3")
            .join("qemu-img.exe");
        if p1.is_file() {
            return Ok(p1);
        }
        let p2 = self.qemu_dir.join("runtime-stable").join("qemu-img.exe");
        if p2.is_file() {
            return Ok(p2);
        }
        bail!("qemu-img.exe not found in runtime-11.1.3 or runtime-stable")
    }

    fn overlay_path(&self) -> PathBuf {
        self.qemu_dir.join("disk").join("win10-ltsc-session.qcow2")
    }

    fn vars_path(&self) -> PathBuf {
        self.qemu_dir.join("disk").join("uefi-vars.fd")
    }

    fn vars_backup_path(&self, name: &str) -> PathBuf {
        self.qemu_dir
            .join("disk")
            .join("snapshots-vars")
            .join(format!("{}.uefi-vars.fd", name))
    }

    pub fn is_qemu_running() -> bool {
        let out = Command::new("tasklist")
            .args(["/FI", "IMAGENAME eq qemu-system-x86_64.exe", "/NH"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        match out {
            Ok(o) => String::from_utf8_lossy(&o.stdout).contains("qemu-system-x86_64.exe"),
            Err(_) => false,
        }
    }

    fn validate_name(name: &str) -> Result<()> {
        if name.is_empty() || name.len() > 64 {
            bail!("Invalid snapshot name '{}': length must be 1..64", name);
        }
        let mut chars = name.chars();
        if !chars.next().unwrap().is_ascii_alphanumeric() {
            bail!("Snapshot name '{}' must start with an alphanumeric char", name);
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
            bail!("Snapshot name '{}' contains invalid characters", name);
        }
        Ok(())
    }

    pub fn list(&self) -> Result<Value> {
        let qimg = self.resolve_qemu_img()?;
        let overlay = self.overlay_path();
        if !overlay.is_file() {
            bail!("Overlay image not found: {}", overlay.display());
        }
        let out = Command::new(&qimg)
            .args(["snapshot", "-l", &overlay.to_string_lossy()])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .context("Failed to run qemu-img snapshot -l")?;
        if !out.status.success() {
            bail!("qemu-img snapshot -l failed: {}", String::from_utf8_lossy(&out.stderr));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut snaps = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("Snapshot") || trimmed.starts_with("ID") {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 6 && parts[0].chars().all(|c| c.is_ascii_digit()) {
                let name = parts[1].to_string();
                let vars_synced = self.vars_backup_path(&name).is_file();
                snaps.push(SnapshotEntry {
                    id: parts[0].to_string(),
                    name,
                    vm_size: format!("{} {}", parts[2], parts[3]),
                    date: format!("{} {}", parts[4], parts[5]),
                    vm_clock: parts.get(6).copied().unwrap_or("").to_string(),
                    vars_synced,
                });
            }
        }
        Ok(json!({
            "ok": true,
            "backend": "qemu",
            "overlay": overlay.to_string_lossy(),
            "count": snaps.len(),
            "snapshots": snaps
        }))
    }

    pub fn take(&self, name: &str) -> Result<Value> {
        Self::validate_name(name)?;
        if Self::is_qemu_running() {
            bail!("qemu-system-x86_64.exe is running! Shut down the VM cleanly before taking an offline snapshot.");
        }
        let qimg = self.resolve_qemu_img()?;
        let overlay = self.overlay_path();
        let out = Command::new(&qimg)
            .args(["snapshot", "-c", name, &overlay.to_string_lossy()])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        if !out.status.success() {
            bail!("qemu-img snapshot -c failed: {}", String::from_utf8_lossy(&out.stderr));
        }
        let vars = self.vars_path();
        let dst = self.vars_backup_path(name);
        if let Some(p) = dst.parent() {
            let _ = fs::create_dir_all(p);
        }
        let mut vars_synced = false;
        if vars.is_file() {
            fs::copy(&vars, &dst)?;
            vars_synced = true;
        }
        Ok(json!({ "ok": true, "action": "snapshot_take", "name": name, "vars_synced": vars_synced }))
    }

    pub fn restore(&self, name: &str) -> Result<Value> {
        Self::validate_name(name)?;
        if Self::is_qemu_running() {
            bail!("qemu-system-x86_64.exe is running! Shut down the VM cleanly before restoring a snapshot.");
        }
        let qimg = self.resolve_qemu_img()?;
        let overlay = self.overlay_path();
        let out = Command::new(&qimg)
            .args(["snapshot", "-a", name, &overlay.to_string_lossy()])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        if !out.status.success() {
            bail!("qemu-img snapshot -a failed: {}", String::from_utf8_lossy(&out.stderr));
        }
        let src = self.vars_backup_path(name);
        let vars = self.vars_path();
        let mut vars_restored = false;
        if src.is_file() {
            fs::copy(&src, &vars)?;
            vars_restored = true;
        }
        Ok(json!({ "ok": true, "action": "snapshot_restore", "name": name, "vars_restored": vars_restored }))
    }

    pub fn delete(&self, name: &str) -> Result<Value> {
        Self::validate_name(name)?;
        if Self::is_qemu_running() {
            bail!("qemu-system-x86_64.exe is running! Shut down the VM cleanly before deleting a snapshot.");
        }
        let qimg = self.resolve_qemu_img()?;
        let overlay = self.overlay_path();
        let out = Command::new(&qimg)
            .args(["snapshot", "-d", name, &overlay.to_string_lossy()])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        if !out.status.success() {
            bail!("qemu-img snapshot -d failed: {}", String::from_utf8_lossy(&out.stderr));
        }
        let _ = fs::remove_file(self.vars_backup_path(name));
        Ok(json!({ "ok": true, "action": "snapshot_delete", "name": name }))
    }
}
