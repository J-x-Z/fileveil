// SPDX-License-Identifier: MPL-2.0
//! Versioned software-watermark protocols and bounded executable forensics.
use crate::heritage::signing::PublicKey;
use crate::project::ProjectKey;
use fileveil_core::{Limits, Report, Result};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::atomic::AtomicBool};

mod aether_sdk;
mod container;
mod forensics;
mod packet;
mod pipeline;
mod source;
mod tools;

/// Report support per operation instead of treating a valid signature as proof
/// of arbitrary program behavior or watermark resistance.
pub fn capabilities() -> serde_json::Value {
    serde_json::json!({
        "schema": "fileveil.software.capabilities.v1",
        "known_packet_signature_and_keyed_decode": {
            "status": "stable", "protocol": "fileveil.software.packet.v1",
            "scope": "Ed25519 signature, ChaCha20Poly1305 claims and carrier checksum; issuer trust requires explicit anchors"
        },
        "known_structure_footer_roundtrip": {
            "status": "stable", "protocol": "FVSWTAIL01/FVSWM01",
            "scope": "exact authenticated original-byte restoration; signed platform containers protected; no program execution claim"
        },
        "source_and_llvm_ir_transform": {
            "status": "experimental", "scope": "controlled source or canonical IR restoration with an explicit compatible toolchain"
        },
        "compiler_companion": {
            "status": "experimental", "workflow": "tools/software-watermark/project-build.py",
            "languages": ["C", "C++", "Rust"],
            "scope": "named CMake or Cargo executable targets; independent extraction and optional behavior comparison; final artifact binding requires project manifest"
        },
        "aether_package":{"status":"experimental","schema":"fileveil.aether.asset.v1",
            "public_receipt":"fileveil.aether.issued.v1","signing":"Ed25519","encryption":"XChaCha20Poly1305","owner_only_decryption":true,"runtime_pin":"pinned_fvap_and_reference_to_aeth",
            "pin_backends":["aether_stdlib","openssl_3"],"byte_binding":["aeth","ath","wasm"],"native_qisa_adk":cfg!(feature="aether"),
            "qisa_order_signal":"capacity_dependent","anti_decompilation":"not_assessed"},
        "aetherlang_llvm": {"status":"experimental","compiler":aether_sdk::COMPILERS[0],
            "supported_compilers":aether_sdk::COMPILERS,
            "extensions":[".aeth",".ath"],"native_only":true,"stages":["compiler","ir"],
            "scope":"entry file and canonical LLVM IR, including compiled imports. Final byte identity requires separate verification"},
        "rustc_llvm_plugin": {"status": "unsupported", "reason": "no validated stable rustc plugin ABI; the Cargo companion workflow does not inject a rustc pass"},
        "unknown_watermark_detection": {"status": "not_assessed"},
        "arbitrary_semantic_equivalence": {"status": "not_assessed"},
        "anti_removal_strength": {"status": "experimental"}
    })
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftwareAction {
    #[default]
    Inspect,
    Detect,
    Extract,
    Proof,
    Pin,
    Mark,
    Clean,
    Verify,
    Compare,
    BuildPlugin,
    Lab,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftwareMode {
    #[default]
    Compiler,
    Ir,
    Source,
    Structure,
    Aether,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SoftwareRequest {
    pub action: SoftwareAction,
    pub mode: SoftwareMode,
    pub input_path: PathBuf,
    pub output_path: Option<PathBuf>,
    /// Unmarked source/IR for controlled rebuilds or a second binary for comparison.
    pub reference_path: Option<PathBuf>,
    pub key: Option<ProjectKey>,
    pub work_id: String,
    pub copy_id: String,
    pub author: String,
    pub version: String,
    pub created_at: String,
    pub llvm_directory: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aethc: Option<PathBuf>,
    pub plugin_path: Option<PathBuf>,
    pub optimization: String,
    pub target_triple: Option<String>,
    pub compiler_arguments: Vec<String>,
    /// Program execution requires this explicit local opt-in.
    pub allow_execution: bool,
    pub test_arguments: Vec<Vec<String>>,
    pub trusted_keys: Vec<PublicKey>,
    pub disclose_private: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub encrypt: bool,
    /// Generate a pin for a 64-bit application that already links libcrypto 3.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub pin_openssl: bool,
    pub timeout_seconds: u64,
}

impl Default for SoftwareRequest {
    fn default() -> Self {
        Self {
            action: SoftwareAction::Inspect,
            mode: SoftwareMode::Compiler,
            input_path: PathBuf::new(),
            output_path: None,
            reference_path: None,
            key: None,
            work_id: String::new(),
            copy_id: String::new(),
            author: String::new(),
            version: String::new(),
            created_at: String::new(),
            llvm_directory: None,
            aethc: None,
            plugin_path: None,
            optimization: "O2".into(),
            target_triple: None,
            compiler_arguments: Vec::new(),
            allow_execution: false,
            test_arguments: Vec::new(),
            trusted_keys: Vec::new(),
            disclose_private: false,
            encrypt: false,
            pin_openssl: false,
            timeout_seconds: 120,
        }
    }
}

pub fn run(request: &SoftwareRequest, limits: &Limits, cancelled: &AtomicBool) -> Result<Report> {
    pipeline::run(request, limits, cancelled)
}

pub fn publish_staged(
    input: &std::path::Path,
    staged: &std::path::Path,
    output: &std::path::Path,
    report: &mut Report,
    limits: &Limits,
    request: &SoftwareRequest,
) -> Result<()> {
    pipeline::publish_staged(input, staged, output, report, limits, request)
}

#[cfg(test)]
mod capability_tests {
    #[test]
    fn stable_protocol_checks_do_not_claim_unassessed_compiler_strength() {
        let value = super::capabilities();
        assert_eq!(
            value["known_packet_signature_and_keyed_decode"]["status"],
            "stable"
        );
        assert_eq!(
            value["known_structure_footer_roundtrip"]["status"],
            "stable"
        );
        assert_eq!(value["rustc_llvm_plugin"]["status"], "unsupported");
        assert_eq!(value["compiler_companion"]["status"], "experimental");
        assert_eq!(value["anti_removal_strength"]["status"], "experimental");
        assert_eq!(
            value["arbitrary_semantic_equivalence"]["status"],
            "not_assessed"
        );
    }
}

// FVPROV1 6928 W3siYm9keSI6eyJhY3Rvcl9rZXlfaWQiOiI5OWVhNjNlZmNjZmQwZmRiZDY4ZTE2ZWQ4ZjAzZDMzN2YxNWVjMmU0YTZhM2Q2NGUxMWQ3MTRlYTFlNTQyNTMzIiwiYWxnb3JpdGhtIjoiRWQyNTUxOSIsImF1dGhvciI6IkoteC1aL0ZpbGVWZWlsIiwiY29udGVudF9zaGEyNTYiOiIwMzYyODkwOGUzNjJlZmExYzc4YTk1Nzk2YTg5MjM5YzI4ZDAzMTA2NzJmZWYxZGE2MTRmYWE2YjBiOGE4MThmIiwiY29weV9pZCI6InYwLjcuMC1iZXRhLjEiLCJjcmVhdGVkX2F0IjoiMjAyNi0xMi0yMyIsImVkaXRpb24iOiJiZXRhIiwiaXNzdWVyX3BvbGljeSI6bnVsbCwia2luZCI6ImNyZWF0ZSIsIm1vZGUiOiJzZWxmX3NpZ24iLCJwYXJlbnRfdmVyc2lvbiI6bnVsbCwicHJldmlvdXNfcmVjb3JkX3NoYTI1NiI6bnVsbCwic2NoZW1hIjoiZmlsZXZlaWwucHJvdmVuYW5jZS5zaWduYXR1cmUudjIiLCJzZXF1ZW5jZSI6MCwidHJhbnNmZXJfdG9fa2V5X2lkIjpudWxsLCJ2ZXJzaW9uIjoidjAuNy4wLWJldGEuMSIsIndvcmtfaWQiOiJodHRwczovL2dpdGh1Yi5jb20vSi14LVovZmlsZXZlaWwvc291cmNlL2NyYXRlcy9maWxldmVpbC1lbmdpbmUvc3JjL3NvZnR3YXJlL21vZC5ycyJ9LCJzaWduYXR1cmVzIjpbeyJrZXlfaWQiOiI5OWVhNjNlZmNjZmQwZmRiZDY4ZTE2ZWQ4ZjAzZDMzN2YxNWVjMmU0YTZhM2Q2NGUxMWQ3MTRlYTFlNTQyNTMzIiwicHVibGljX2tleV9oZXgiOiJhZGIzZTE3Y2QxMmY5NTZkMDA3MGUxNjYzZjUzMTUzN2ZjZWRmNzMwOGQwMTY1OGZlYTQ1NmZlZWE4ZjdmYmM1Iiwic2lnbmF0dXJlX2hleCI6ImI1NDI1ZmEyMGE1YjAyOGUzYmI1ZmZlMDFkYjFmMGIzZmIxYjE0NGRhNjU2ZmVjMDdmMjkxMDIwYWM5ZWRhZDFiODZlZWZiMTZmYzRhMTAyOTE2OTdjMzg1YjBmNTk4MjRlNDJkNjUwMGFlMWNiNDUyZjhjY2U3YzJhNTlhZTA2In1dfV0= FVPROV1-END
