//! Compiles the tiny macOS `LocalAuthentication` Objective-C helper into `callyard-cli`
//! so `callyard companion trust` and `callyard launch` can present native 1-tap Touch ID
//! enrollment prompts without spawning a separate helper binary or adding crate dependencies.

fn main() {
    println!("cargo:rerun-if-changed=src/local_auth_macos.m");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    let out_dir =
        std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR must be set by Cargo"));
    let obj_path = out_dir.join("local_auth_macos.o");
    let lib_path = out_dir.join("liblocal_auth_macos.a");

    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let arch = match target_arch.as_str() {
        "x86_64" => "x86_64",
        "aarch64" | "" => "arm64",
        other => other,
    };
    let deploy_target = std::env::var("MACOSX_DEPLOYMENT_TARGET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "11.0".to_string());

    let status = std::process::Command::new("/usr/bin/clang")
        .args([
            "-c",
            "-fobjc-arc",
            "-O2",
            "-Wall",
            "-Wextra",
            "-arch",
            arch,
            &format!("-mmacosx-version-min={deploy_target}"),
            "-o",
        ])
        .arg(&obj_path)
        .arg("src/local_auth_macos.m")
        .status()
        .expect("failed to invoke /usr/bin/clang for local_auth_macos.m");
    assert!(
        status.success(),
        "/usr/bin/clang failed compiling src/local_auth_macos.m with {status}"
    );

    let ar_status = std::process::Command::new("/usr/bin/ar")
        .args(["rcs"])
        .arg(&lib_path)
        .arg(&obj_path)
        .status()
        .expect("failed to invoke /usr/bin/ar for liblocal_auth_macos.a");
    assert!(
        ar_status.success(),
        "/usr/bin/ar failed creating liblocal_auth_macos.a with {ar_status}"
    );

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=local_auth_macos");
    println!("cargo:rustc-link-lib=framework=LocalAuthentication");
    println!("cargo:rustc-link-lib=framework=Security");
    println!("cargo:rustc-link-lib=framework=Foundation");
}
