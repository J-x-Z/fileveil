// SPDX-License-Identifier: MPL-2.0
// Only native, explicit builds link the Aether SDK. Plain Cargo and Android
// builds do not look up a compiler or load a runtime at startup.
#[cfg(feature = "aether")]
#[path = "src/software/aether_sdk.rs"]
mod aether_sdk;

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
        .expect("Install AetherLang 0.3.3 or specify FILEVEIL_AETHC");
    assert!(compiler.is_absolute(), "FILEVEIL_AETHC must be absolute");
    let sdk = compiler.canonicalize().expect("Cannot resolve aethc");
    let sdk = sdk.parent().expect("Invalid SDK directory");
    println!("cargo:rerun-if-changed={}", compiler.display());
    println!("cargo:rerun-if-changed=src/software/aether_sdk.rs");
    println!("cargo:rerun-if-changed={}", sdk.join("stdlib").display());
    let version = Command::new(&compiler)
        .arg("-V")
        .output()
        .expect("Cannot launch aethc");
    assert!(
        version.status.success() && aether_sdk::validated(&version.stdout).is_some(),
        "Expected aethc 0.3.3 (standard or self-hosted) or standard aethc 0.3.2"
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

// FVPROV1 2386 W3siYm9keSI6eyJhY3Rvcl9rZXlfaWQiOiI5OWVhNjNlZmNjZmQwZmRiZDY4ZTE2ZWQ4ZjAzZDMzN2YxNWVjMmU0YTZhM2Q2NGUxMWQ3MTRlYTFlNTQyNTMzIiwiYWxnb3JpdGhtIjoiRWQyNTUxOSIsImF1dGhvciI6IkoteC1aL0ZpbGVWZWlsIiwiY29udGVudF9zaGEyNTYiOiIzZmY0NjhjMGRkMmEzNzIyYzNmMjM4NmQ5MzRlZmE0YjM0OTViYjMxZDUyNTY2ZmFmZmI3OGM0Njk2ZjEzYjhjIiwiY29weV9pZCI6InYwLjcuMC1iZXRhLjIiLCJjcmVhdGVkX2F0IjoiMjAyNi0xMi0yMyIsImVkaXRpb24iOiJiZXRhIiwiaXNzdWVyX3BvbGljeSI6bnVsbCwia2luZCI6ImNyZWF0ZSIsIm1vZGUiOiJzZWxmX3NpZ24iLCJwYXJlbnRfdmVyc2lvbiI6bnVsbCwicHJldmlvdXNfcmVjb3JkX3NoYTI1NiI6bnVsbCwic2NoZW1hIjoiZmlsZXZlaWwucHJvdmVuYW5jZS5zaWduYXR1cmUudjIiLCJzZXF1ZW5jZSI6MCwidHJhbnNmZXJfdG9fa2V5X2lkIjpudWxsLCJ2ZXJzaW9uIjoidjAuNy4wLWJldGEuMiIsIndvcmtfaWQiOiJodHRwczovL2dpdGh1Yi5jb20vSi14LVovZmlsZXZlaWwvc291cmNlL2NyYXRlcy9maWxldmVpbC1lbmdpbmUvYnVpbGQucnMifSwic2lnbmF0dXJlcyI6W3sia2V5X2lkIjoiOTllYTYzZWZjY2ZkMGZkYmQ2OGUxNmVkOGYwM2QzMzdmMTVlYzJlNGE2YTNkNjRlMTFkNzE0ZWExZTU0MjUzMyIsInB1YmxpY19rZXlfaGV4IjoiYWRiM2UxN2NkMTJmOTU2ZDAwNzBlMTY2M2Y1MzE1MzdmY2VkZjczMDhkMDE2NThmZWE0NTZmZWVhOGY3ZmJjNSIsInNpZ25hdHVyZV9oZXgiOiJkYWE5YzdiMDM5NTlkNWI4NjExMjM3NjI1OTUxNDc5ZDE3M2ZmNDhmMmYzZjNhYTFhMTM0YmM0NzhjMDBlNGU5ZjFmZjU2ODdjMjMwNjRlNTQxOTgyMDc0ODAwZmY5MThmNzlmMmVlNGNiYWVlYzBjNGIxZWRlZWFhMGZmYzkwOSJ9XX1d FVPROV1-END
