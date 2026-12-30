use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=lans.rc");
    println!("cargo:rerun-if-changed=assets/LANS.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile("lans.rc", embed_resource::NONE)
            .manifest_optional()
            .unwrap();
        copy_steam_runtime_dll();
    }
}

/// Steamworks links against `steam_api64.dll` at load time. Copy it next to the
/// built executables so plain `cargo build` output is runnable without running
/// the release packaging script first.
fn copy_steam_runtime_dll() {
    let out_dir = match std::env::var("OUT_DIR") {
        Ok(dir) => PathBuf::from(dir),
        Err(_) => return,
    };
    // OUT_DIR = target/<profile>/build/lans-app-<hash>/out
    let Some(profile_dir) = out_dir.ancestors().nth(3) else {
        return;
    };
    let steam_build_dir = profile_dir.join("build").join("steamworks-sys");
    let Ok(entries) = std::fs::read_dir(&steam_build_dir) else {
        return;
    };
    let dst = profile_dir.join("steam_api64.dll");
    for entry in entries.flatten() {
        let src = entry.path().join("out").join("steam_api64.dll");
        if src.is_file() {
            println!("cargo:rerun-if-changed={}", src.display());
            if !dst.is_file() {
                let _ = std::fs::copy(&src, &dst);
            }
            break;
        }
    }
}
