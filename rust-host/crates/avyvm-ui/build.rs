use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=../../../control-center/assets/stealth-vm.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico = manifest_dir
        .join("..")
        .join("..")
        .join("..")
        .join("control-center")
        .join("assets")
        .join("stealth-vm.ico");
    if !ico.is_file() {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_file = out_dir.join("avyvm_icon.rc");
    let res_file = out_dir.join("avyvm_icon.res");
    let ico_escaped = ico.to_string_lossy().replace('\\', "\\\\");
    let _ = fs::write(&rc_file, format!("1 ICON \"{}\"\n", ico_escaped));

    let rc_candidates = [
        r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\rc.exe",
        r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.22621.0\x64\rc.exe",
        "rc.exe",
    ];
    for rc_bin in rc_candidates {
        let status = Command::new(rc_bin)
            .args([
                "/nologo",
                "/fo",
                &res_file.to_string_lossy(),
                &rc_file.to_string_lossy(),
            ])
            .status();
        if let Ok(st) = status {
            if st.success() && res_file.is_file() {
                println!("cargo:rustc-link-arg-bin=avyvm-control-center={}", res_file.display());
                return;
            }
        }
    }
}
