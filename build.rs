//! Embeds `assets/n7ssh.ico` into Windows `.exe` binaries when cross-compiling or building on Windows.

fn main() {
    println!("cargo:rerun-if-changed=assets/n7ssh.ico");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }
    let out_dir = std::env::var("OUT_DIR").unwrap_or_default();
    let rc_path = std::path::Path::new(&out_dir).join("n7ssh_icon.rc");
    let ico_abs = std::path::Path::new("assets/n7ssh.ico")
        .canonicalize()
        .unwrap_or_else(|_| std::path::PathBuf::from("assets/n7ssh.ico"));
    let rc = format!("1 ICON \"{}\"\n", ico_abs.to_string_lossy().replace('\\', "/"));
    if std::fs::write(&rc_path, rc).is_err() {
        return;
    }
    let res_path = std::path::Path::new(&out_dir).join("n7ssh_icon.res");
    for tool in ["windres", "x86_64-w64-mingw32-windres"] {
        if let Ok(st) = std::process::Command::new(tool)
            .arg(&rc_path)
            .args(["-O", "coff", "-o"])
            .arg(&res_path)
            .status()
            && st.success()
        {
            println!("cargo:rustc-link-arg={}", res_path.display());
            return;
        }
    }
}
