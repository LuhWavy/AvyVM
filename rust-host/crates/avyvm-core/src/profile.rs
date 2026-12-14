use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmProfile {
    #[serde(default = "default_backend")]
    pub backend: String,
    #[serde(default = "default_vm_name")]
    pub vm_name: String,
    #[serde(default = "default_ssh_host")]
    pub ssh_host: String,
    #[serde(default = "default_ssh_port")]
    pub ssh_port: u16,
    #[serde(default = "default_ssh_user")]
    pub ssh_user: String,
    #[serde(default)]
    pub ssh_key: String,
    #[serde(default = "default_qmp_port")]
    pub qmp_port: u16,
    #[serde(default = "default_debug_port")]
    pub debug_port: u16,
    #[serde(default = "default_kdnet_port")]
    pub kdnet_port: u16,
    #[serde(default = "default_audit_exe")]
    pub audit_exe: String,
    #[serde(default = "default_debug_tools_dir")]
    pub debug_tools_dir: String,
    #[serde(default = "default_ai_work_dir")]
    pub ai_work_dir: String,
    #[serde(default = "default_benchmarks_dir")]
    pub benchmarks_dir: String,
    #[serde(default)]
    pub qemu_launcher: String,
    #[serde(default)]
    pub qemu_snapshot_manager: String,
    #[serde(default)]
    pub qemu_clipboard_bridge: String,
    #[serde(default = "default_mem")]
    pub qemu_memory_mb: u32,
    #[serde(default = "default_cpu")]
    pub qemu_cpu_brand: String,
    #[serde(default = "default_true")]
    pub qemu_stealth: bool,
    #[serde(default = "default_true")]
    pub qemu_usb_tablet: bool,
    #[serde(default = "default_true")]
    pub qemu_oem_tables: bool,
    #[serde(default = "default_debug_port")]
    pub qemu_debug_port_forward: u16,
}

fn default_backend() -> String { "qemu".into() }
fn default_vm_name() -> String { "Win10-LTSC-QEMU-Baseline".into() }
fn default_ssh_host() -> String { "127.0.0.1".into() }
fn default_ssh_port() -> u16 { 2223 }
fn default_ssh_user() -> String { "Alex".into() }
fn default_qmp_port() -> u16 { 4445 }
fn default_debug_port() -> u16 { 5005 }
fn default_kdnet_port() -> u16 { 50000 }
fn default_audit_exe() -> String { r"C:\Users\Alex\vm-audit.exe".into() }
fn default_debug_tools_dir() -> String { r"C:\Users\Alex\Tools".into() }
fn default_ai_work_dir() -> String { r"C:\Users\Alex\Desktop\ai work".into() }
fn default_benchmarks_dir() -> String { r"C:\Users\Alex\Tools\Benchmarks".into() }
fn default_mem() -> u32 { 0 }
fn default_cpu() -> String { "auto".into() }
fn default_true() -> bool { true }

impl VmProfile {
    pub fn find_project_root() -> PathBuf {
        if let Ok(env_root) = std::env::var("AVYVM_ROOT") {
            let p = PathBuf::from(env_root);
            if p.join("ai-control").is_dir() {
                return p;
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            for anc in exe.ancestors() {
                if anc.join("ai-control").join("vm_profile_qemu.json").is_file() {
                    return anc.to_path_buf();
                }
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            for anc in cwd.ancestors() {
                if anc.join("ai-control").join("vm_profile_qemu.json").is_file() {
                    return anc.to_path_buf();
                }
            }
        }
        if let Ok(home) = std::env::var("USERPROFILE") {
            let h = PathBuf::from(home);
            // Pointer file created by Setup-AvyVM.ps1
            let ptr_file = h.join("Desktop").join("AvyVM").join(".avyvm-root");
            if let Ok(raw) = fs::read_to_string(&ptr_file) {
                let p = PathBuf::from(raw.trim());
                if p.join("ai-control").join("vm_profile_qemu.json").is_file() {
                    return p;
                }
            }
            for cand in [
                h.join("Desktop").join("AvyVM").join("Project"),
                h.join("AvyVM"),
                h.join(".gemini").join("antigravity").join("scratch").join("undetected-vm"),
            ] {
                if cand.join("ai-control").join("vm_profile_qemu.json").is_file() {
                    return cand;
                }
            }
        }
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    }

    fn resolve_portable_path(raw: &str, root: &Path, default_rel: &str) -> String {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = Path::new(trimmed);
            if p.is_absolute() && p.exists() {
                return trimmed.to_string();
            }
            if !p.is_absolute() {
                let joined = root.join(p);
                if joined.exists() {
                    return joined.to_string_lossy().into_owned();
                }
            }
        }
        root.join(default_rel).to_string_lossy().into_owned()
    }

    pub fn default_profile_path() -> PathBuf {
        Self::find_project_root()
            .join("ai-control")
            .join("vm_profile_qemu.json")
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("Failed to read VM profile at {}", path.display()))?;
        let mut prof: VmProfile = serde_json::from_str(&raw)
            .with_context(|| format!("Failed to parse VM profile JSON at {}", path.display()))?;
        let root = Self::find_project_root();
        prof.ssh_key = Self::resolve_portable_path(&prof.ssh_key, &root, r"ai-control\keys\vm_ed25519");
        prof.qemu_launcher = Self::resolve_portable_path(&prof.qemu_launcher, &root, r"windows-host\qemu\launch.py");
        prof.qemu_snapshot_manager = Self::resolve_portable_path(&prof.qemu_snapshot_manager, &root, r"windows-host\qemu\snapshot_manager.py");
        prof.qemu_clipboard_bridge = Self::resolve_portable_path(&prof.qemu_clipboard_bridge, &root, r"windows-host\qemu\clipboard_bridge.py");
        Ok(prof)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let pretty = serde_json::to_string_pretty(self)?;
        fs::write(path, pretty)
            .with_context(|| format!("Failed to write VM profile at {}", path.display()))?;
        Ok(())
    }

    pub fn apply_updates(&mut self, updates: &Map<String, Value>) {
        if let Some(v) = updates.get("qemu_memory_mb").and_then(|x| x.as_u64()) {
            self.qemu_memory_mb = (v as u32).clamp(2048, 32768);
        }
        if let Some(v) = updates.get("qemu_cpu_brand").and_then(|x| x.as_str()) {
            let clean: String = v.chars().filter(|&c| c != ',').take(48).collect();
            if !clean.trim().is_empty() {
                self.qemu_cpu_brand = clean;
            }
        }
        if let Some(v) = updates.get("ai_work_dir").and_then(|x| x.as_str()) {
            if !v.trim().is_empty() {
                self.ai_work_dir = v.trim().to_string();
            }
        }
        if let Some(v) = updates.get("ssh_port").and_then(|x| x.as_u64()) {
            self.ssh_port = v as u16;
        }
        if let Some(v) = updates.get("qmp_port").and_then(|x| x.as_u64()) {
            self.qmp_port = v as u16;
        }
        if let Some(v) = updates.get("qemu_debug_port_forward").and_then(|x| x.as_u64()) {
            self.qemu_debug_port_forward = v as u16;
            self.debug_port = v as u16;
        }
        if let Some(v) = updates.get("qemu_stealth").and_then(|x| x.as_bool()) {
            self.qemu_stealth = v;
        }
        if let Some(v) = updates.get("qemu_usb_tablet").and_then(|x| x.as_bool()) {
            self.qemu_usb_tablet = v;
        }
        if let Some(v) = updates.get("qemu_oem_tables").and_then(|x| x.as_bool()) {
            self.qemu_oem_tables = v;
        }
    }
}
