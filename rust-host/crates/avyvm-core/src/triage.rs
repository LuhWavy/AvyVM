use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

#[derive(Debug, Serialize)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_address: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub entropy: f64,
    pub suspicious: bool,
}

#[derive(Debug, Serialize)]
pub struct LocalTriageReport {
    pub ok: bool,
    pub path: String,
    pub size_bytes: usize,
    pub sha256: String,
    pub overall_entropy: f64,
    pub is_pe: bool,
    pub arch: String,
    pub entry_point: Option<String>,
    pub sections: Vec<SectionInfo>,
    pub suspicious_indicators: Vec<String>,
    pub sample_strings: Vec<String>,
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    (ent * 1000.0).round() / 1000.0
}

pub fn triage_local_file(path: &Path, max_strings: usize) -> Result<LocalTriageReport> {
    let data = fs::read(path).with_context(|| format!("Failed to read {}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    let sha256 = format!("{:X}", hasher.finalize());
    let overall_entropy = shannon_entropy(&data);

    let mut is_pe = false;
    let mut arch = "Unknown".to_string();
    let mut entry_point = None;
    let mut sections = Vec::new();
    let mut indicators = Vec::new();

    if data.len() > 0x40 && &data[0..2] == b"MZ" {
        let pe_off = u32::from_le_bytes(data[0x3C..0x40].try_into().unwrap()) as usize;
        if pe_off + 24 < data.len() && &data[pe_off..pe_off + 4] == b"PE\0\0" {
            is_pe = true;
            let machine = u16::from_le_bytes(data[pe_off + 4..pe_off + 6].try_into().unwrap());
            arch = match machine {
                0x8664 => "x64 (AMD64)".into(),
                0x014C => "x86 (i386)".into(),
                0xAA64 => "ARM64".into(),
                _ => format!("0x{:04X}", machine),
            };
            let n_sec = u16::from_le_bytes(data[pe_off + 6..pe_off + 8].try_into().unwrap()) as usize;
            let opt_sz = u16::from_le_bytes(data[pe_off + 20..pe_off + 22].try_into().unwrap()) as usize;
            if pe_off + 24 + 20 <= data.len() {
                let ep = u32::from_le_bytes(data[pe_off + 40..pe_off + 44].try_into().unwrap());
                entry_point = Some(format!("0x{:X}", ep));
            }
            let sec_off = pe_off + 24 + opt_sz;
            for s in 0..n_sec {
                let o = sec_off + s * 40;
                if o + 40 > data.len() {
                    break;
                }
                let raw_name = &data[o..o + 8];
                let name = String::from_utf8_lossy(raw_name)
                    .trim_end_matches('\0')
                    .to_string();
                let v_size = u32::from_le_bytes(data[o + 8..o + 12].try_into().unwrap());
                let v_addr = u32::from_le_bytes(data[o + 12..o + 16].try_into().unwrap());
                let r_size = u32::from_le_bytes(data[o + 16..o + 20].try_into().unwrap());
                let r_ptr = u32::from_le_bytes(data[o + 20..o + 24].try_into().unwrap()) as usize;
                let end = (r_ptr + r_size as usize).min(data.len());
                let ent = if r_ptr < end {
                    shannon_entropy(&data[r_ptr..end])
                } else {
                    0.0
                };
                let suspicious = ent >= 7.2 || (r_size == 0 && v_size > 0x10000);
                if ent >= 7.2 {
                    indicators.push(format!("High-entropy section '{}' ({:.3} — likely packed/encrypted)", name, ent));
                }
                if r_size == 0 && v_size > 0x10000 {
                    indicators.push(format!("Virtual-only section '{}' (RawSize=0, VSize={} — packer stub)", name, v_size));
                }
                sections.push(SectionInfo {
                    name,
                    virtual_address: format!("0x{:X}", v_addr),
                    virtual_size: v_size,
                    raw_size: r_size,
                    entropy: ent,
                    suspicious,
                });
            }
        }
    }

    // Fast ASCII string sweep for suspicious APIs/URLs/paths
    let keywords = [
        "http://", "https://", "PhysicalDrive", "NtShutdownSystem", "SeShutdownPrivilege",
        "IsDebuggerPresent", "NtSetInformationThread", "api.telegram.org", "leveldb",
        "vssadmin", "bcdedit", ".pdb", "VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread",
    ];
    let mut sample_strings = Vec::new();
    let mut cur = Vec::with_capacity(128);
    for &b in &data {
        if (0x20..=0x7E).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= 6 && cur.len() <= 200 {
                if let Ok(s) = std::str::from_utf8(&cur) {
                    let matched = keywords.iter().any(|k| s.to_ascii_lowercase().contains(&k.to_ascii_lowercase()));
                    if matched && sample_strings.len() < max_strings {
                        sample_strings.push(s.to_string());
                    }
                }
            }
            cur.clear();
        }
    }

    Ok(LocalTriageReport {
        ok: true,
        path: path.to_string_lossy().into_owned(),
        size_bytes: data.len(),
        sha256,
        overall_entropy,
        is_pe,
        arch,
        entry_point,
        sections,
        suspicious_indicators: indicators,
        sample_strings,
    })
}
