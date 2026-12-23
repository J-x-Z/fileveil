// SPDX-License-Identifier: MPL-2.0
// Only native, explicit builds link the Aether SDK. Plain Cargo and Android
// builds do not look up a compiler or load a runtime at startup.
#[cfg(not(feature = "aether"))]
fn main() {}

#[cfg(feature = "aether")]
fn main() {
    use std::{env, path::PathBuf, process::Command};
    const SOURCE: &str = "aether/watermark.aeth";
    println!("cargo:rerun-if-changed={SOURCE}");
    println!("cargo:rerun-if-env-changed=FILEVEIL_AETHC");
    println!("cargo:rerun-if-env-changed=PATH");
    assert_eq!(
        env::var_os("HOST"),
        env::var_os("TARGET"),
        "The optional aether feature requires a native build"
    );
    let compiler = env::var_os("FILEVEIL_AETHC")
        .map(PathBuf::from)
        .or_else(|| {
            env::split_paths(&env::var_os("PATH")?)
                .filter(|d| d.is_absolute())
                .map(|d| d.join(format!("aethc{}", env::consts::EXE_SUFFIX)))
                .find(|p| p.is_file())
        })
        .expect("Install AetherLang 0.3.2 or specify FILEVEIL_AETHC");
    assert!(compiler.is_absolute(), "FILEVEIL_AETHC must be absolute");
    let sdk = compiler.canonicalize().expect("Cannot resolve aethc");
    let sdk = sdk.parent().expect("Invalid SDK directory");
    println!("cargo:rerun-if-changed={}", compiler.display());
    println!("cargo:rerun-if-changed={}", sdk.join("stdlib").display());
    let version = Command::new(&compiler)
        .arg("-V")
        .output()
        .expect("Cannot launch aethc");
    assert!(
        version.status.success()
            && String::from_utf8_lossy(&version.stdout).trim() == "aethc 0.3.2",
        "The aether feature is tested with AetherLang 0.3.2"
    );
    let obj = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("fv-aether.o");
    let ok = Command::new(&compiler)
        .args([
            "build",
            SOURCE,
            "--backend",
            "llvm",
            "-O2",
            "--emit-obj",
            "-o",
        ])
        .arg(&obj)
        .status()
        .expect("Cannot build the Aether watermark module");
    assert!(ok.success(), "Aether watermark module failed to compile");
    cc::Build::new().object(obj).compile("fileveil_aether");
}
