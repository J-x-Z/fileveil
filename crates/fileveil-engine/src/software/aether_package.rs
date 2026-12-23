// SPDX-License-Identifier: MPL-2.0
//! Offline Aether asset envelopes. Only signed original bytes are stored.
//! Issuance is deterministic, and its digest is signed too. Nothing is loaded,
//! compiled, dispatched to an accelerator, or evaluated from an input file.
use super::{
    Publication, Snapshot, SoftwareAction, SoftwareRequest, details_mut, packet,
    publish_with_policy, tools,
};
use crate::heritage::signing::{self, RecordSignature, SigningKey};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use fileveil_core::{Error, Limits, Outcome, Report, Result, digest};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{path::Path, sync::atomic::AtomicBool};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"FVAE01\0\0";
const DOMAIN: &[u8] = b"FileVeil Aether asset signature v1\0";
const AAD: &[u8] = b"FileVeil Aether authenticated payload v1\0";
const KEY_LABEL: &[u8] = b"FileVeil Aether asset XChaCha20Poly1305 v1\0";
const SCHEMA: &str = "fileveil.aether.asset.v1";
const MAX_ASSET: usize = 16 * 1024 * 1024 + 80;
const MAX_HEADER: usize = 4096;
const MAX_INNER: usize = packet::MAX_PACKET_BYTES * 2 + 512;
pub(super) const MAX_TOTAL: u64 = (MAX_ASSET + MAX_HEADER + MAX_INNER + 32) as u64;
type Buffer = Zeroizing<Vec<u8>>;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Aeth,
    Ath,
    Aqi,
    Adk,
    Wasm,
    Native,
    Ir,
}
impl Kind {
    fn from_path(path: &Path) -> Result<Self> {
        match path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "aeth" => Ok(Self::Aeth),
            "ath" => Ok(Self::Ath),
            "aqi" => Ok(Self::Aqi),
            "adk" => Ok(Self::Adk),
            "wasm" => Ok(Self::Wasm),
            _ => Err(Error::Unsupported(
                "Choose .aeth, .ath, .aqi, .adk or .wasm for an Aether package".into(),
            )),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inner {
    kind: Kind,
    issued_sha256: String,
    packet_hex: String,
}
#[derive(Serialize, Deserialize, PartialEq)]
enum Protection {
    Signed,
    XChaCha20Poly1305,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    schema: String,
    protection: Protection,
    nonce_hex: String,
    payload_sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    body: Header,
    signature: RecordSignature,
}
fn invalid() -> Error {
    Error::Verification("Malformed or inconsistent Aether package".into())
}

fn frame<T: Serialize>(meta: &T, data: &[u8], limit: usize) -> Result<Buffer> {
    let encoded = signing::canonical(meta)?;
    if encoded.len() > limit {
        return Err(invalid());
    }
    let mut result = Zeroizing::new(Vec::with_capacity(4 + encoded.len() + data.len()));
    result.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
    result.extend_from_slice(&encoded);
    result.extend_from_slice(data);
    Ok(result)
}
fn unframe<T: Serialize + DeserializeOwned>(bytes: &[u8], limit: usize) -> Result<(T, &[u8])> {
    let prefix = bytes.get(..4).ok_or_else(invalid)?;
    let size = u32::from_le_bytes(prefix.try_into().map_err(|_| invalid())?) as usize;
    if size > limit || bytes.len() <= 4 + size {
        return Err(invalid());
    }
    let encoded = &bytes[4..4 + size];
    let value: T = serde_json::from_slice(encoded).map_err(|_| invalid())?;
    if signing::canonical(&value)? != encoded {
        return Err(invalid());
    }
    Ok((value, &bytes[4 + size..]))
}

fn cipher(key: &SigningKey) -> Result<XChaCha20Poly1305> {
    let material = packet::derive(key, KEY_LABEL);
    XChaCha20Poly1305::new_from_slice(material.as_ref()).map_err(|_| invalid())
}

fn seal(plain: &[u8], owner: &SigningKey, encrypt: bool) -> Result<Buffer> {
    let mut nonce = [0u8; 24];
    let ciphertext;
    let (protection, nonce_hex, data) = if encrypt {
        getrandom::getrandom(&mut nonce)
            .map_err(|_| Error::Io("Aether package randomness unavailable".into()))?;
        ciphertext = cipher(owner)?
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plain,
                    aad: AAD,
                },
            )
            .map_err(|_| invalid())?;
        (
            Protection::XChaCha20Poly1305,
            packet::hex(&nonce),
            ciphertext.as_slice(),
        )
    } else {
        (Protection::Signed, String::new(), plain)
    };
    let body = Header {
        schema: SCHEMA.into(),
        protection,
        nonce_hex,
        payload_sha256: digest(data),
    };
    let signature = signing::sign_detached(DOMAIN, &body, owner)?;
    let encoded = frame(&Envelope { body, signature }, data, MAX_HEADER)?;
    let mut out = Zeroizing::new(Vec::with_capacity(MAGIC.len() + encoded.len()));
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&encoded);
    Ok(out)
}

// Compact, public receipt. There is no source, path, plaintext claim, date or
// signing secret here. The packet hash links to the private signed claims.
// It is exportable only after a matching identity verifies the original.
const PROOF_MAGIC: &[u8; 8] = b"FVAP01\0\0";
const PROOF_SCHEMA: &str = "fileveil.aether.issued.v1";
const PROOF_DOMAIN: &[u8] = b"FileVeil Aether issued asset receipt v1\0";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Issued {
    schema: String,
    kind: Kind,
    issued_sha256: String,
    identity_packet_sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    body: Issued,
    signature: RecordSignature,
}
fn check_signer(
    req: &SoftwareRequest,
    key: Option<&SigningKey>,
    signer: &RecordSignature,
) -> Result<bool> {
    let trusted = req
        .trusted_keys
        .iter()
        .any(|k| k.key_id == signer.key_id && k.ed25519_hex == signer.public_key_hex);
    if !req.trusted_keys.is_empty() && !trusted {
        return Err(Error::Blocked(
            "Aether package signer is outside the selected trust anchors".into(),
        ));
    }
    if key.is_some_and(|k| k.public_key().key_id != signer.key_id) {
        return Err(Error::Blocked(
            "Selected identity does not match the Aether package signer".into(),
        ));
    }
    Ok(trusted)
}

fn read_proof(bytes: &[u8]) -> Result<Proof> {
    let raw = bytes
        .strip_prefix(PROOF_MAGIC)
        .filter(|b| b.len() <= MAX_HEADER)
        .ok_or_else(invalid)?;
    let proof: Proof = serde_json::from_slice(raw).map_err(|_| invalid())?;
    let body = &proof.body;
    if body.schema != PROOF_SCHEMA
        || signing::canonical(&proof)? != raw
        || [&body.issued_sha256, &body.identity_packet_sha256]
            .iter()
            .any(|v| {
                v.len() != 64
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
    {
        return Err(invalid());
    }
    signing::verify_detached(PROOF_DOMAIN, body, &proof.signature)?;
    Ok(proof)
}
fn create_proof(kind: Kind, issued: &[u8], packet: &[u8], owner: &SigningKey) -> Result<Buffer> {
    let body = Issued {
        schema: PROOF_SCHEMA.into(),
        kind,
        issued_sha256: digest(issued),
        identity_packet_sha256: digest(packet),
    };
    let signature = signing::sign_detached(PROOF_DOMAIN, &body, owner)?;
    let mut out = Zeroizing::new(PROOF_MAGIC.to_vec());
    out.extend(signing::canonical(&Proof { body, signature })?);
    let proof = read_proof(&out)?;
    if proof.signature.key_id != owner.public_key().key_id
        || proof.body.issued_sha256 != digest(issued)
        || proof.body.identity_packet_sha256 != digest(packet)
        || proof.body.kind != kind
    {
        return Err(invalid());
    }
    Ok(out)
}

// A source/IR packet by itself does not bind all the bytes after linking.
// Sign the actual bytes while still inside the controlled build transaction.
pub(super) fn build_receipt(
    executable: bool,
    issued: &[u8],
    packet: &[u8],
    key: &SigningKey,
) -> Result<Value> {
    let kind = if executable { Kind::Native } else { Kind::Ir };
    let encoded = create_proof(kind, issued, packet, key)?;
    serde_json::to_value(read_proof(&encoded)?).map_err(|_| invalid())
}

fn publish_asset(
    req: &SoftwareRequest,
    source: &Snapshot,
    data: &[u8],
    report: &mut Report,
    limits: &Limits,
    details: &mut Value,
) -> Result<()> {
    let input = &req.input_path;
    let output = req.output_path.as_deref().ok_or_else(invalid)?;
    let security = security_attributes(&source.attributes)?;
    let omitted = source.attributes.len() - security.len();
    details["filesystem"] = json!({"binding":"data_fork_only","omitted_attribute_count":omitted,
                    "preserved_security_markers":security.len()});
    if omitted > 0 {
        report.warnings.push(
            "The copy omits ancillary filesystem attributes. It restores the data fork only."
                .into(),
        );
    }
    if !security.is_empty() {
        report.warnings.push(
            "OS security markers remain outside the package and can include an origin URL.".into(),
        );
    }
    publish_with_policy(
        input,
        output,
        source,
        data,
        report,
        limits,
        Publication {
            executable: false,
            attributes: &security,
        },
    )?;
    Ok(())
}

// Project only the signed member of the local build report. Other fields,
// filenames, verdicts and paths are never trusted or followed.
fn receipt_from_build_report(
    source: &Snapshot,
    req: &SoftwareRequest,
    limits: &Limits,
    report: &mut Report,
) -> Result<()> {
    #[derive(Deserialize)]
    struct Build {
        output_sha256: String,
        advanced: Advanced,
    }
    #[derive(Deserialize)]
    struct Advanced {
        software: Software,
    }
    #[derive(Deserialize)]
    struct Software {
        aether_receipt: Proof,
    }
    let build: Build = serde_json::from_slice(&source.bytes).map_err(|_| {
        Error::Input(
            "Expected a FileVeil AetherLang build report with a signed output receipt".into(),
        )
    })?;
    let proof = build.advanced.software.aether_receipt;
    if !matches!(proof.body.kind, Kind::Native | Kind::Ir)
        || proof.body.issued_sha256 != build.output_sha256
    {
        return Err(invalid());
    }
    let mut encoded = PROOF_MAGIC.to_vec();
    encoded.extend(signing::canonical(&proof)?);
    if req.action != SoftwareAction::Proof {
        return verify_proof(req, limits, source, &encoded, report);
    }
    let proof = read_proof(&encoded)?;
    let key = packet::load_key(req)?.ok_or_else(invalid)?;
    let trusted = check_signer(req, Some(&key), &proof.signature)?;
    let mut details = json!({"schema":PROOF_SCHEMA,"kind":proof.body.kind,"signature":"valid",
        "key_id":proof.signature.key_id,"owner_key_matched":true,"trust":if trusted{"trusted"}else{"not_assessed"},
        "verification_scope":"build_receipt_export","issued_sha256":proof.body.issued_sha256,
        "identity_packet_sha256":proof.body.identity_packet_sha256,"input_executed":false,
        "published":"public_receipt"});
    publish_asset(req, source, &encoded, report, limits, &mut details)?;
    details_mut(report)["aether"] = details;
    report.result = Outcome::VerifiedWithinScope;
    Ok(())
}

// Only a validated digest and an observed length are inserted. In particular
// the input path, names, claims, JSON strings and secret keys never enter code.
fn asset_pin_source(sha: &str, length: usize, openssl: bool) -> Result<String> {
    if length == 0 || sha.len() != 64 {
        return Err(invalid());
    }
    let bytes: [u8; 32] = packet::unhex(sha)?.try_into().map_err(|_| invalid())?;
    // The JXZ wrapper adds asset_matches to the standard module. For a
    // direct OpenSSL pin, provide that entry point here for the same consumer.
    let (imports, hash, adapter) = if openssl {
        (
            r#"// Requires a 64-bit target and OpenSSL 3 libcrypto at link time.
extern "C" {
    fn EVP_Q_digest(ctx:*void,name:*u8,props:*u8,data:*void,len:u64,out:*u8,written:*u64)->i32;
}"#,
            r#"let mut actual:[u8;32]=[0;32];
    let mut written:u64=0;
    if EVP_Q_digest(0 as *void,"SHA256",0 as *u8,data as *void,length,&mut actual[0] as *u8,&mut written as *u64)!=1 || written!=32 {return false;}"#,
            "\npub fn asset_matches(data:*u8,length:u64)->bool {fileveil_asset_matches(data,length)}\n",
        )
    } else {
        (
            "use sha256::{Sha256,sha256_new,sha256_update,sha256_digest};",
            "let mut state:Sha256=sha256_new();\n    if !sha256_update(&mut state as *Sha256,data,length) {return false;}\n    let actual:[u8;32]=sha256_digest(state);",
            "",
        )
    };
    Ok(format!(
        r#"// Generated by FileVeil. Compare the same buffer the application will use.
// The build verified the public receipt. This check covers only these bytes.
{imports}

pub fn fileveil_asset_matches(data:*u8,length:u64)->bool {{
    if data==0 as *u8 || length!={length} {{return false;}}
    let expected:[u8;32]={bytes:?};
    {hash}
    for i in 0..32 {{
        if actual[i]!=expected[i] {{return false;}}
    }}
    true
}}
{adapter}"#
    ))
}

fn verify_proof(
    req: &SoftwareRequest,
    limits: &Limits,
    source: &Snapshot,
    bytes: &[u8],
    report: &mut Report,
) -> Result<()> {
    if !matches!(
        req.action,
        SoftwareAction::Verify
            | SoftwareAction::Inspect
            | SoftwareAction::Detect
            | SoftwareAction::Pin
    ) || req.disclose_private
    {
        return Err(Error::Blocked(
            "Public Aether receipts are read-only and contain no private declarations".into(),
        ));
    }
    let proof = read_proof(bytes)?;
    let key = packet::load_key(req)?;
    let trusted = check_signer(req, key.as_ref(), &proof.signature)?;
    let mut details = json!({"schema":PROOF_SCHEMA,"kind":proof.body.kind,
        "signature":"valid","key_id":proof.signature.key_id,"owner_key_matched":key.is_some(),
        "trust":if trusted {"trusted"}else{"not_assessed"},
        "issued_sha256":proof.body.issued_sha256,"identity_packet_sha256":proof.body.identity_packet_sha256,
        "input_executed":false,"verification_scope":"receipt_signature_only"});
    if !trusted && key.is_none() {
        report.warnings.push(
            "Pin the publisher's public key independently to authenticate the issuer.".into(),
        );
    }
    if let Some(path) = &req.reference_path {
        // Linked programs and IR use the same limit as their compiler workflow.
        // A .fva envelope is smaller and has its own format bound.
        let mut bound = limits.clone();
        if !matches!(proof.body.kind, Kind::Native | Kind::Ir) {
            bound.max_file_bytes = bound.max_file_bytes.min(MAX_ASSET as u64);
        }
        let candidate = Snapshot::open(path, &bound)?;
        let sha = digest(&candidate.bytes);
        if !candidate.unchanged(path, &bound)? {
            return Err(Error::Verification("Compared file changed".into()));
        }
        let matches = proof.body.issued_sha256 == sha;
        details["reference"] = json!({"issued_bytes_match":matches,"sha256":sha});
        details["verification_scope"] = "receipt_and_issued_bytes".into();
        report.result = if matches {
            Outcome::VerifiedWithinScope
        } else {
            Outcome::Failed
        };
        if req.action == SoftwareAction::Pin && matches {
            if !trusted {
                return Err(Error::Blocked(
                    "Pin requires an independently trusted publisher".into(),
                ));
            }
            let module = asset_pin_source(
                &proof.body.issued_sha256,
                candidate.bytes.len(),
                req.pin_openssl,
            )?;
            publish_asset(req, source, module.as_bytes(), report, limits, &mut details)?;
            details["published"] = "aether_asset_pin".into();
            details["runtime"] = json!({"algorithm":"sha256","size_bytes":candidate.bytes.len(),
                "function":"fileveil_asset_matches","signature_checked_at":"generation",
                "backend":if req.pin_openssl {"openssl_3"}else{"aether_stdlib"},
                "requires_private_key":false,"runtime_execution":"not_assessed"});
        }
        if !matches {
            report
                .warnings
                .push("Issued file does not match the public receipt.".into());
        }
    } else {
        report.result = Outcome::PartiallyVerified;
        report.warnings.push(
            "Receipt signature only. Supply the issued file as a reference to verify its bytes."
                .into(),
        );
    }
    details_mut(report)["aether"] = details;
    Ok(())
}

/// Exact public signature and ciphertext binding are verifiable without
/// access to the owner's identity. Decryption is a separate, local decision.
fn authenticate<'a>(
    bytes: &'a [u8],
    req: &SoftwareRequest,
    key: Option<&SigningKey>,
    report: &mut Value,
) -> Result<(Envelope, &'a [u8])> {
    let (outer, data) =
        unframe::<Envelope>(bytes.strip_prefix(MAGIC).ok_or_else(invalid)?, MAX_HEADER)?;
    let h = &outer.body;
    let encrypted = h.protection == Protection::XChaCha20Poly1305;
    if h.schema != SCHEMA
        || data.len() > MAX_INNER + MAX_ASSET + 20
        || h.payload_sha256 != digest(data)
        || if encrypted {
            h.nonce_hex.len() != 48 || packet::unhex(&h.nonce_hex)?.len() != 24 || data.len() <= 16
        } else {
            !h.nonce_hex.is_empty()
        }
    {
        return Err(invalid());
    }
    signing::verify_detached(DOMAIN, h, &outer.signature)?;
    let signer = &outer.signature;
    let trusted = check_signer(req, key, signer)?;
    *report = json!({"schema":SCHEMA,"signature":"valid","key_id":signer.key_id,
        "trust":if trusted {"trusted"}else{"not_assessed"},"owner_key_matched":key.is_some(),
        "payload_digest":"valid","protection":h.protection,"payload_verified":false,
        "input_executed":false,"decryption":if encrypted {"key_required"}else{"not_required"}});
    Ok((outer, data))
}

/// AEAD verification and the Ed25519 identity check precede any SDK parsing.
struct Asset<'a> {
    kind: Kind,
    data: &'a [u8],
    info: Value,
    #[cfg(feature = "aether")]
    layout: Option<crate::aether::Layout>,
}
impl<'a> Asset<'a> {
    fn parse(kind: Kind, data: &'a [u8]) -> Result<Self> {
        if data.is_empty() || data.len() > MAX_ASSET || data.starts_with(MAGIC) {
            return Err(Error::Blocked(
                "Expected one non-empty, bounded Aether asset, not a nested package".into(),
            ));
        }
        #[cfg(feature = "aether")]
        let mut layout = None;
        let info = match kind {
            Kind::Aeth | Kind::Ath => {
                let text = std::str::from_utf8(data)
                    .map_err(|_| Error::Input("Expected UTF-8 AetherLang source".into()))?;
                if text.contains('\0')
                    || text.starts_with("FILEVEIL-ED25519-KEY-")
                    || text.contains("PRIVATE KEY-----")
                {
                    return Err(Error::Blocked(
                        "Invalid source or sensitive key material".into(),
                    ));
                }
                json!({"scope":"utf8_source_bytes","source_compiled":false})
            }
            Kind::Native | Kind::Ir => return Err(invalid()),
            Kind::Wasm => {
                if !data.starts_with(b"\0asm\x01\0\0\0") {
                    return Err(Error::Input("Expected a WebAssembly v1 header".into()));
                }
                json!({"scope":"wasm_v1_header_and_byte_digest","module_validity":"not_assessed"})
            }
            #[cfg(feature = "aether")]
            Kind::Adk => crate::aether::device(data)?,
            #[cfg(feature = "aether")]
            Kind::Aqi => {
                let parsed = crate::aether::Layout::parse(data)?;
                let info = parsed.stats();
                layout = Some(parsed);
                info
            }
            #[cfg(not(feature = "aether"))]
            Kind::Adk | Kind::Aqi => {
                return Err(Error::Unsupported(
                    "QISA and ADK validation require a FileVeil build with the aether feature"
                        .into(),
                ));
            }
        };
        Ok(Self {
            kind,
            data,
            info,
            #[cfg(feature = "aether")]
            layout,
        })
    }

    fn issue(&self, _witness: u64) -> Result<Buffer> {
        #[cfg(feature = "aether")]
        if let Some(layout) = &self.layout {
            return Ok(Zeroizing::new(layout.issue(self.data, _witness)?));
        }
        Ok(Zeroizing::new(self.data.to_vec()))
    }
    fn check(&self, _candidate: &[u8], _witness: u64) -> Result<Value> {
        #[cfg(feature = "aether")]
        if let Some(layout) = &self.layout {
            return layout.signal(self.data, _candidate, _witness);
        }
        Ok(json!({"state":"signature_only","embedded":false}))
    }
}

fn pack(asset: &Asset<'_>, req: &SoftwareRequest, owner: &SigningKey) -> Result<Buffer> {
    let tag = packet::prepare(req, owner, &digest(asset.data), None)?;
    let issued = asset.issue(tag.witness)?;
    let inner = Inner {
        kind: asset.kind,
        issued_sha256: digest(&issued),
        packet_hex: packet::hex(&tag.bytes),
    };
    let plain = frame(&inner, asset.data, MAX_INNER)?;
    seal(&plain, owner, req.encrypt)
}

/// A public verification of a locked package deliberately returns no bytes.
fn open(
    bytes: &[u8],
    req: &SoftwareRequest,
    key: Option<&SigningKey>,
    reference: Option<&[u8]>,
    report: &mut Value,
) -> Result<Option<Buffer>> {
    let (outer, payload) = authenticate(bytes, req, key, report)?;
    let unlocked;
    let plain = if outer.body.protection == Protection::Signed {
        payload
    } else {
        let Some(key) = key else {
            return Ok(None);
        };
        let nonce: [u8; 24] = packet::unhex(&outer.body.nonce_hex)?
            .try_into()
            .map_err(|_| invalid())?;
        unlocked = Zeroizing::new(
            cipher(key)?
                .decrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: payload,
                        aad: AAD,
                    },
                )
                .map_err(|_| Error::Verification("Aether payload authentication failed".into()))?,
        );
        report["decryption"] = "valid".into();
        unlocked.as_slice()
    };
    let (inner, original) = unframe::<Inner>(plain, MAX_INNER)?;
    if inner.packet_hex.len() > 2 * packet::MAX_PACKET_BYTES || inner.issued_sha256.len() != 64 {
        return Err(invalid());
    }
    let identity = packet::inspect(
        &packet::unhex(&inner.packet_hex)?,
        key,
        &req.trusted_keys,
        req.disclose_private,
    )?;
    if identity["key_id"] != outer.signature.key_id
        || identity["signature"] != "valid"
        || !identity["ir_sha256"].is_null()
        || identity["input_sha256"] != digest(original)
        || (key.is_some() && identity["decryption"] != "valid")
    {
        return Err(invalid());
    }
    let witness = u64::from_str_radix(identity["witness_hex"].as_str().ok_or_else(invalid)?, 16)
        .map_err(|_| invalid())?;
    let asset = Asset::parse(inner.kind, original)?;
    let issued = asset.issue(witness)?;
    if inner.issued_sha256 != digest(&issued) {
        return Err(invalid());
    }
    let regenerated = asset.check(&issued, witness)?;
    if !matches!(
        regenerated["state"].as_str(),
        Some("exact" | "insufficient_capacity" | "signature_only")
    ) {
        return Err(invalid());
    }
    report["kind"] = json!(asset.kind);
    report["identity"] = identity;
    report["payload_verified"] = true.into();
    report["issued_sha256"] = inner.issued_sha256.into();
    report["issued_differs_from_source"] = (issued.as_slice() != original).into();
    report["fingerprint"] = regenerated;
    if let Some(observed) = reference {
        let signal = asset.check(observed, witness)?;
        report["reference"] = json!({"issued_bytes_match":observed==issued.as_slice(),
            "sha256":digest(observed),"fingerprint":signal});
    }
    report["asset"] = asset.info;
    if req.action == SoftwareAction::Proof {
        let owner = key.ok_or_else(|| {
            Error::Blocked("Creating a public receipt requires the signing identity".into())
        })?;
        return create_proof(
            asset.kind,
            &issued,
            &packet::unhex(&inner.packet_hex)?,
            owner,
        )
        .map(Some);
    }
    if req.action == SoftwareAction::Extract {
        return Ok(Some(issued));
    }
    Ok(Some(Zeroizing::new(original.to_vec())))
}

fn validate(req: &SoftwareRequest) -> Result<()> {
    use SoftwareAction::*;
    if !matches!(
        req.action,
        Mark | Clean | Extract | Proof | Pin | Verify | Inspect | Detect
    ) || req.allow_execution
        || req.aethc.is_some()
        || req.llvm_directory.is_some()
        || req.plugin_path.is_some()
        || !req.compiler_arguments.is_empty()
        || !req.test_arguments.is_empty()
        || req.target_triple.is_some()
        || req.trusted_keys.len() > 128
        || (req.reference_path.is_some() && !matches!(req.action, Verify | Pin))
        || (req.encrypt && req.action != Mark)
        || matches!(req.action, Mark | Clean | Extract | Proof | Pin) != req.output_path.is_some()
    {
        return Err(Error::Input("Aether packages allow local data operations only. Mark, Extract, Proof, Pin and Clean require a new output. Verify and Pin accept a comparison file".into()));
    }
    if req.action == Pin
        && (req.trusted_keys.is_empty()
            || req.reference_path.is_none()
            || req.key.is_some()
            || req.disclose_private
            || !req.output_path.as_ref().is_some_and(|p| {
                p.extension().is_some_and(|e| e == "aeth")
                    && p.file_stem().and_then(|s| s.to_str()).is_some_and(|s| {
                        !s.eq_ignore_ascii_case("sha256")
                            && s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                            && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    })
            }))
    {
        return Err(Error::Input(
            "Pin requires a public .fvap, trusted keys, the issued file and a new module such as asset_pin.aeth. Do not supply a private key.".into(),
        ));
    }
    if req.action == Proof
        && (!req
            .output_path
            .as_ref()
            .and_then(|p| p.extension())
            .is_some_and(|e| e.eq_ignore_ascii_case("fvap"))
            || req.key.is_none())
    {
        return Err(Error::Input(
            "Proof requires the matching signing identity and a new .fvap path".into(),
        ));
    }
    if req.action == Mark
        && !req
            .output_path
            .as_ref()
            .and_then(|p| p.extension())
            .is_some_and(|e| e.eq_ignore_ascii_case("fva"))
    {
        return Err(Error::Input(
            "Save the signed Aether package as a new .fva file".into(),
        ));
    }
    Ok(())
}

// The signature and AEAD cover the data fork. Never copy unrelated plaintext
// xattrs or NTFS data streams alongside it. Keep platform security markers.
fn security_attributes(attributes: &[crate::os::Attribute]) -> Result<Vec<crate::os::Attribute>> {
    let mut selected = Vec::new();
    for attribute in attributes {
        let name = attribute.name.to_string_lossy();
        if name == "com.apple.ResourceFork" {
            return Err(Error::Blocked(
                "Aether packages cannot preserve a resource fork".into(),
            ));
        }
        if name.eq_ignore_ascii_case(":Zone.Identifier:$DATA")
            || matches!(
                name.as_ref(),
                "com.apple.quarantine" | "com.apple.provenance" | "security.selinux"
            )
        {
            selected.push(attribute.clone());
        }
    }
    Ok(selected)
}

pub(super) fn run(
    req: &SoftwareRequest,
    limits: &Limits,
    cancel: &AtomicBool,
    source: &Snapshot,
    report: &mut Report,
) -> Result<()> {
    use SoftwareAction::*;
    validate(req)?;
    let input = &req.input_path;
    if source.bytes.starts_with(PROOF_MAGIC) {
        return verify_proof(req, limits, source, &source.bytes, report);
    }
    if req.action == Pin {
        return Err(Error::Input(
            "Pin requires a public FileVeil .fvap receipt".into(),
        ));
    }
    if matches!(req.action, Proof | Verify | Inspect | Detect)
        && source.bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{')
    {
        return receipt_from_build_report(source, req, limits, report);
    }
    let bounded = Limits {
        max_file_bytes: limits.max_file_bytes.min(MAX_TOTAL),
        ..limits.clone()
    };
    let limits = &bounded;
    let mut details = Value::Null;
    if !source.bytes.starts_with(MAGIC) && matches!(req.action, Inspect | Detect | Verify) {
        if !source.bytes.starts_with(b"AQI1") && !source.bytes.starts_with(b"ADK1") {
            return Err(invalid());
        }
        let kind = if source.bytes.starts_with(b"AQI1") {
            Kind::Aqi
        } else {
            Kind::Adk
        };
        let asset = Asset::parse(kind, &source.bytes)?;
        details_mut(report)["aether"] = json!({"schema":SCHEMA,"kind":kind,"signature":"absent","asset":asset.info,
            "fingerprint":{"state":"not_assessed"},"input_executed":false});
        report.warnings.push("Raw image structure alone cannot identify a copy. Verify the signed .fva with the raw file as its reference.".into());
        report.result = if req.action == Verify {
            Outcome::Failed
        } else {
            Outcome::PartiallyVerified
        };
        return Ok(());
    }
    let key = packet::load_key(req)?;
    let reference = req
        .reference_path
        .as_ref()
        .map(|p| Snapshot::open(p, limits))
        .transpose()?;
    tools::check_cancel(cancel)?;
    let package;
    let encoded = if req.action == Mark {
        let owner = key.as_ref().ok_or_else(|| {
            Error::Blocked("Aether marking requires a local signing identity".into())
        })?;
        let asset = Asset::parse(Kind::from_path(input)?, &source.bytes)?;
        package = pack(&asset, req, owner)?;
        if package.len() as u64 > limits.max_file_bytes {
            return Err(Error::Blocked(
                "Aether package would exceed the configured read limit".into(),
            ));
        }
        package.as_slice()
    } else {
        source.bytes.as_slice()
    };
    tools::check_cancel(cancel)?;
    let bytes = open(
        encoded,
        req,
        key.as_ref(),
        reference.as_ref().map(|s| s.bytes.as_slice()),
        &mut details,
    )?;
    if let (Some(path), Some(snapshot)) = (&req.reference_path, &reference)
        && !snapshot.unchanged(path, limits)?
    {
        return Err(Error::Verification(
            "Compared Aether asset changed during verification".into(),
        ));
    }
    if details["trust"] != "trusted" && key.is_none() {
        report.warnings.push("Signature integrity was checked. Publisher trust requires an independently pinned key.".into());
    }
    if let Some(result) = bytes {
        if req.action == Mark && result.as_slice() != source.bytes {
            return Err(invalid());
        }
        if details["fingerprint"]["state"] == "exact" {
            report.warnings.push("The reversible QISA order signal is copyable. Only matching signed bytes authenticate a specific issued file.".into());
        } else {
            report.warnings.push(
                "Signature and byte binding only. No embedded gate-order fingerprint was added."
                    .into(),
            );
        }
        if reference.is_some() && details["reference"]["issued_bytes_match"] != true {
            report.result = Outcome::Failed;
            report.warnings.push("Reference bytes differ from this signed issue. Similarity cannot validate a changed copy.".into());
        } else {
            report.result = Outcome::VerifiedWithinScope;
            if req.output_path.is_some() {
                tools::check_cancel(cancel)?;
                let data = if req.action == Mark {
                    encoded
                } else {
                    result.as_slice()
                };
                publish_asset(req, source, data, report, limits, &mut details)?;
                details["published"] = json!(match req.action {
                    Mark => "signed_package",
                    Extract => "issued_asset",
                    Proof => "public_receipt",
                    _ => "exact_original",
                });
                if req.action == Clean {
                    details["restoration"] = "exact_original_bytes".into();
                }
            }
        }
        details["verification_scope"] = "signed_package_and_reconstructed_asset_bytes".into();
    } else {
        if req.output_path.is_some() || req.reference_path.is_some() || req.disclose_private {
            return Err(Error::Blocked("An encrypted Aether asset requires its matching local identity to recover or compare bytes".into()));
        }
        report.result = Outcome::PartiallyVerified;
        details["verification_scope"] = "signature_and_ciphertext_only".into();
        report.warnings.push("Encrypted payload unopened. Only its outer signature and ciphertext digest were verified.".into());
    }
    details_mut(report)["aether"] = details;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::ProjectKey;
    use crate::software::{SoftwareMode, run as perform};
    use std::fs;

    const SOURCE: &[u8] = b"fn main()->i32{return 30191;}\n";
    fn settings() -> SoftwareRequest {
        SoftwareRequest {
            mode: SoftwareMode::Aether,
            action: SoftwareAction::Mark,
            work_id: "work-aether".into(),
            copy_id: "owner-copy-one".into(),
            author: "not-a-public-claim".into(),
            ..Default::default()
        }
    }
    #[test]
    fn locked_asset_scopes_claims_and_detects_tamper() {
        let owner = SigningKey::generate().unwrap();
        let stranger = SigningKey::generate().unwrap();
        let mut req = settings();
        req.encrypt = true;
        let asset = Asset::parse(Kind::Aeth, SOURCE).unwrap();
        let bytes = pack(&asset, &req, &owner).unwrap();
        let second = pack(&asset, &req, &owner).unwrap();
        assert_ne!(bytes, second);
        for secret in [
            SOURCE,
            req.author.as_bytes(),
            req.work_id.as_bytes(),
            digest(SOURCE).as_bytes(),
        ] {
            assert!(!bytes.windows(secret.len()).any(|w| w == secret));
        }
        req.action = SoftwareAction::Verify;
        req.encrypt = false;
        let mut view = Value::Null;
        assert!(open(&bytes, &req, None, None, &mut view).unwrap().is_none());
        assert_eq!(view["signature"], "valid");
        assert_eq!(view["trust"], "not_assessed");
        assert_eq!(view["payload_verified"], false);
        assert!(view.get("identity").is_none());
        assert!(open(&bytes, &req, Some(&stranger), None, &mut view).is_err());
        req.trusted_keys = vec![stranger.public_key()];
        assert!(open(&bytes, &req, None, None, &mut view).is_err());
        req.trusted_keys = vec![owner.public_key()];
        assert_eq!(
            open(&bytes, &req, Some(&owner), None, &mut view)
                .unwrap()
                .unwrap()
                .as_slice(),
            SOURCE
        );
        assert_eq!(view["trust"], "trusted");
        assert_eq!(view["identity"]["decoded"], true);
        assert!(!view.to_string().contains(&req.author));
        req.disclose_private = true;
        open(&bytes, &req, Some(&owner), None, &mut view).unwrap();
        assert_eq!(view["identity"]["claims"]["author"], req.author);
        for i in [
            0,
            7,
            8,
            11,
            12,
            46,
            bytes.len() / 2,
            bytes.len() - 17,
            bytes.len() - 1,
        ] {
            let mut modified = bytes.clone();
            modified[i] ^= 1;
            assert!(open(&modified, &req, Some(&owner), None, &mut view).is_err());
        }
        for n in [0, 1, 8, 12, 32, bytes.len() - 1] {
            assert!(open(&bytes[..n], &req, None, None, &mut view).is_err());
        }
        // A correctly signed but invalid AEAD payload cannot be extracted.
        let (mut outer, payload) = unframe::<Envelope>(&bytes[8..], MAX_HEADER).unwrap();
        let mut bad = payload.to_vec();
        bad[0] ^= 1;
        outer.body.payload_sha256 = digest(&bad);
        outer.signature = signing::sign_detached(DOMAIN, &outer.body, &owner).unwrap();
        let mut signed = MAGIC.to_vec();
        signed.extend_from_slice(&frame(&outer, &bad, MAX_HEADER).unwrap());
        assert!(open(&signed, &req, Some(&owner), None, &mut view).is_err());
    }
    #[test]
    fn inner_packet_must_come_from_same_issuer_and_bind_original_and_issue() {
        let owner = SigningKey::generate().unwrap();
        let stranger = SigningKey::generate().unwrap();
        let req = settings();
        let asset = Asset::parse(Kind::Aeth, SOURCE).unwrap();
        let bytes = pack(&asset, &req, &owner).unwrap();
        let mut view = Value::Null;
        assert_eq!(
            open(&bytes, &req, None, None, &mut view)
                .unwrap()
                .unwrap()
                .as_slice(),
            SOURCE
        );
        let (_, payload) = unframe::<Envelope>(&bytes[8..], MAX_HEADER).unwrap();
        let (mut inner, original) = unframe::<Inner>(payload, MAX_INNER).unwrap();
        for (issuer, content, issued) in [
            (&stranger, original, original),
            (&owner, b"changed".as_slice(), original),
            (&owner, original, b"other".as_slice()),
        ] {
            inner.issued_sha256 = digest(issued);
            let wrong = seal(&frame(&inner, content, MAX_INNER).unwrap(), issuer, false).unwrap();
            assert!(open(&wrong, &req, None, None, &mut view).is_err());
        }
        assert!(Asset::parse(Kind::Aeth, &bytes).is_err());
        assert!(Asset::parse(Kind::Ath, b"FILEVEIL-ED25519-KEY-V1\n1234").is_err());
        assert!(Asset::parse(Kind::Wasm, b"\0asm\x01\0\0\0").is_ok());
        assert!(Asset::parse(Kind::Wasm, b"\0asm\x02\0\0\0").is_err());
    }
    #[test]
    fn files_keep_original_and_never_publish_failed_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("sample.aeth");
        let sealed = dir.path().join("sample.aeth.fva");
        let output = dir.path().join("copy.aeth");
        let path = dir.path().join("owner.key");
        fs::write(&original, SOURCE).unwrap();
        SigningKey::generate().unwrap().save_new(&path).unwrap();
        let mut req = settings();
        let run = |r: &SoftwareRequest| perform(r, &Limits::default(), &AtomicBool::new(false));
        let key = Some(ProjectKey::File { path });
        req.key = key.clone();
        req.encrypt = true;
        req.input_path = original.clone();
        req.output_path = Some(sealed.clone());
        req.allow_execution = true;
        assert!(run(&req).is_err());
        assert!(!sealed.exists());
        req.allow_execution = false;
        let report = run(&req).unwrap();
        assert_eq!(report.result, Outcome::VerifiedWithinScope);
        assert_eq!(report.integrity.original_unchanged, Some(true));
        let package = fs::read(&sealed).unwrap();
        assert!(run(&req).is_err());
        assert_eq!(fs::read(&sealed).unwrap(), package);
        req.action = SoftwareAction::Extract;
        req.encrypt = false;
        req.key = None;
        req.input_path = sealed.clone();
        req.output_path = Some(output.clone());
        assert!(run(&req).is_err());
        assert!(!output.exists());
        req.key = key;
        req.action = SoftwareAction::Clean;
        let mut corrupted = package.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        fs::write(&sealed, corrupted).unwrap();
        assert!(run(&req).is_err());
        assert!(!output.exists());
        fs::write(&sealed, package).unwrap();
        run(&req).unwrap();
        assert_eq!(fs::read(&output).unwrap(), SOURCE);
        assert_eq!(fs::read(&original).unwrap(), SOURCE);
        req.action = SoftwareAction::Verify;
        req.output_path = None;
        req.reference_path = Some(output.clone());
        assert_eq!(run(&req).unwrap().result, Outcome::VerifiedWithinScope);
        fs::write(&output, b"changed").unwrap();
        assert_eq!(run(&req).unwrap().result, Outcome::Failed);
    }
    #[test]
    fn public_receipt_binds_the_issued_bytes_without_exposing_private_claims() {
        let owner = SigningKey::generate().unwrap();
        let req = settings();
        let asset = Asset::parse(Kind::Aeth, SOURCE).unwrap();
        let signed = pack(&asset, &req, &owner).unwrap();
        let request = SoftwareRequest {
            action: SoftwareAction::Proof,
            ..req.clone()
        };
        let mut details = Value::Null;
        assert!(open(&signed, &request, None, None, &mut details).is_err());
        let mut exported = open(&signed, &request, Some(&owner), None, &mut details)
            .unwrap()
            .unwrap();
        let proof = read_proof(&exported).unwrap();
        assert_eq!(proof.body.issued_sha256, digest(SOURCE));
        assert_eq!(
            proof.body.identity_packet_sha256,
            details["identity"]["packet_sha256"]
        );
        let public = std::str::from_utf8(&exported).unwrap();
        assert!(
            !public.contains("main()")
                && !public.contains(&request.author)
                && !public.contains(&request.work_id)
        );
        let dir = tempfile::tempdir().unwrap();
        let reference = dir.path().join("reference.aeth");
        let proof_path = dir.path().join("proof.fvap");
        fs::write(&proof_path, &exported).unwrap();
        let mut verify = SoftwareRequest {
            action: SoftwareAction::Verify,
            mode: SoftwareMode::Aether,
            input_path: proof_path.clone(),
            trusted_keys: vec![owner.public_key()],
            ..Default::default()
        };
        let run = |req: &SoftwareRequest| perform(req, &Limits::default(), &AtomicBool::new(false));
        assert_eq!(run(&verify).unwrap().result, Outcome::PartiallyVerified);
        fs::write(&reference, SOURCE).unwrap();
        verify.reference_path = Some(reference.clone());
        let report = run(&verify).unwrap();
        assert_eq!(report.result, Outcome::VerifiedWithinScope);
        assert_eq!(
            report.advanced.unwrap()["software"]["aether"]["trust"],
            "trusted"
        );
        fs::write(&reference, b"wrong").unwrap();
        assert_eq!(run(&verify).unwrap().result, Outcome::Failed);
        verify.trusted_keys = vec![SigningKey::generate().unwrap().public_key()];
        assert!(run(&verify).is_err());
        exported[20] ^= 1;
        assert!(read_proof(&exported).is_err());
    }
    #[test]
    fn compiled_receipt_projects_only_signed_bytes_from_the_report() {
        let key = SigningKey::generate().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let receipt = build_receipt(true, b"compiled", b"packet", &key).unwrap();
        let mut json = json!({"output_sha256":digest(b"compiled"),"advanced":{"software":{"aether_receipt":receipt,"other":"not public"}}});
        let build = dir.path().join("build.json");
        let issued = dir.path().join("issued");
        fs::write(&build, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
        fs::write(&issued, b"compiled").unwrap();
        let mut req = SoftwareRequest {
            action: SoftwareAction::Verify,
            mode: SoftwareMode::Aether,
            input_path: build.clone(),
            reference_path: Some(issued.clone()),
            trusted_keys: vec![key.public_key()],
            ..Default::default()
        };
        let run = |r: &SoftwareRequest| perform(r, &Limits::default(), &AtomicBool::new(false));
        assert_eq!(run(&req).unwrap().result, Outcome::VerifiedWithinScope);
        fs::write(&issued, b"relinked").unwrap();
        assert_eq!(run(&req).unwrap().result, Outcome::Failed);
        let path = dir.path().join("owner.key");
        key.save_new(&path).unwrap();
        let exported = dir.path().join("program.fvap");
        req.key = Some(ProjectKey::File { path });
        req.reference_path = None;
        req.action = SoftwareAction::Proof;
        req.output_path = Some(exported.clone());
        run(&req).unwrap();
        let bytes = fs::read(exported).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("not public"));
        assert_eq!(read_proof(&bytes).unwrap().body.kind, Kind::Native);
        json["output_sha256"] = digest(b"relinked").into();
        fs::write(&build, serde_json::to_vec(&json).unwrap()).unwrap();
        req.output_path = Some(dir.path().join("bad.fvap"));
        assert!(run(&req).is_err());
        assert!(!req.output_path.unwrap().exists());
    }

    #[test]
    fn pin_checks_trust_and_file_before_writing_only_public_constants() {
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::generate().unwrap();
        let reference = dir.path().join("sensitive-name.aeth");
        fs::write(&reference, SOURCE).unwrap();
        let proof = dir.path().join("test.fvap");
        fs::write(
            &proof,
            create_proof(Kind::Aeth, SOURCE, b"private", &key).unwrap(),
        )
        .unwrap();
        let output = dir.path().join("asset_pin.aeth");
        let mut req = SoftwareRequest {
            action: SoftwareAction::Pin,
            mode: SoftwareMode::Aether,
            input_path: proof.clone(),
            output_path: Some(output.clone()),
            reference_path: Some(reference.clone()),
            ..Default::default()
        };
        let run = |r: &SoftwareRequest| perform(r, &Limits::default(), &AtomicBool::new(false));
        assert!(run(&req).is_err());
        req.trusted_keys = vec![SigningKey::generate().unwrap().public_key()];
        assert!(run(&req).is_err());
        req.trusted_keys = vec![key.public_key()];
        req.key = Some(ProjectKey::File {
            path: dir.path().join("unused.key"),
        });
        assert!(run(&req).is_err());
        req.key = None;
        req.output_path = Some(dir.path().join("sha256.aeth"));
        assert!(run(&req).is_err());
        req.output_path = Some(output.clone());
        req.input_path = reference.clone();
        assert!(run(&req).is_err());
        req.input_path = proof;
        fs::write(&reference, b"changed").unwrap();
        assert_eq!(run(&req).unwrap().result, Outcome::Failed);
        assert!(!output.exists());
        fs::write(&reference, SOURCE).unwrap();
        let result = run(&req).unwrap();
        assert_eq!(result.result, Outcome::VerifiedWithinScope);
        let text = fs::read_to_string(&output).unwrap();
        assert_eq!(
            text,
            asset_pin_source(&digest(SOURCE), SOURCE.len(), false).unwrap()
        );
        assert!(
            text.contains("fileveil_asset_matches")
                && !text.contains("sensitive-name")
                && !text.contains("private")
                && !text.contains("main()")
        );
        assert!(run(&req).is_err());
        assert_eq!(fs::read_to_string(output).unwrap(), text);
        assert!(asset_pin_source(&digest(SOURCE), 0, false).is_err());
        req.pin_openssl = true;
        req.output_path = Some(dir.path().join("fast_pin.aeth"));
        let report = run(&req).unwrap();
        assert_eq!(
            report.advanced.unwrap()["software"]["aether"]["runtime"]["backend"],
            "openssl_3"
        );
        let fast = fs::read_to_string(req.output_path.as_ref().unwrap()).unwrap();
        assert!(fast.contains("EVP_Q_digest") && fast.contains("written!=32"));
        assert!(fast.contains("pub fn asset_matches(") && !fast.contains("sensitive-name"));
        assert_eq!(
            fast.lines().find(|s| s.contains("let expected:")),
            text.lines().find(|s| s.contains("let expected:"))
        );
        req.action = SoftwareAction::Verify;
        req.output_path = None;
        assert!(matches!(run(&req), Err(Error::Input(_))));
    }

    #[test]
    fn native_receipts_handle_real_link_sizes_within_the_callers_limit() {
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::generate().unwrap();
        let program = dir.path().join("program");
        let receipt = dir.path().join("program.fvap");
        let size = MAX_TOTAL + 1;
        let bytes = vec![42u8; size as usize];
        fs::write(&program, &bytes).unwrap();
        fs::write(
            &receipt,
            create_proof(Kind::Native, &bytes, b"packet", &key).unwrap(),
        )
        .unwrap();
        drop(bytes);
        let req = SoftwareRequest {
            action: SoftwareAction::Verify,
            mode: SoftwareMode::Aether,
            input_path: receipt,
            reference_path: Some(program),
            trusted_keys: vec![key.public_key()],
            ..Default::default()
        };
        let run = |max_file_bytes| {
            perform(
                &req,
                &Limits {
                    max_file_bytes,
                    ..Limits::default()
                },
                &AtomicBool::new(false),
            )
        };
        assert!(matches!(run(size - 1), Err(Error::Blocked(_))));
        assert_eq!(run(size).unwrap().result, Outcome::VerifiedWithinScope);
    }

    #[test]
    fn filesystem_policy_limits_plaintext_outside_package() {
        let input = |name: &str| crate::os::Attribute {
            name: name.into(),
            value: b"not public".to_vec(),
        };
        let metadata = [
            input("com.apple.metadata:kMDItemWhereFroms"),
            input("com.apple.quarantine"),
            input(":zone.identifier:$DATA"),
            input(":Notes:$DATA"),
            input("security.selinux"),
        ];
        let kept = security_attributes(&metadata).unwrap();
        assert_eq!(
            kept,
            [
                metadata[1].clone(),
                metadata[2].clone(),
                metadata[4].clone()
            ]
        );
        assert!(security_attributes(&[input("com.apple.ResourceFork")]).is_err());
    }
}

// FVPROV1 51689 W3siYm9keSI6eyJhY3Rvcl9rZXlfaWQiOiI5OWVhNjNlZmNjZmQwZmRiZDY4ZTE2ZWQ4ZjAzZDMzN2YxNWVjMmU0YTZhM2Q2NGUxMWQ3MTRlYTFlNTQyNTMzIiwiYWxnb3JpdGhtIjoiRWQyNTUxOSIsImF1dGhvciI6IkoteC1aL0ZpbGVWZWlsIiwiY29udGVudF9zaGEyNTYiOiIwOWRmMDAzNjhjYWNlZTkxZmZlNmUyYzBkYjg0ODIxN2IwYmJhMTFjMmU3ODBkOTEzOTdhNjcwYTViOTVjYjliIiwiY29weV9pZCI6InYwLjcuMC1iZXRhLjIiLCJjcmVhdGVkX2F0IjoiMjAyNi0xMi0yMyIsImVkaXRpb24iOiJiZXRhIiwiaXNzdWVyX3BvbGljeSI6bnVsbCwia2luZCI6ImNyZWF0ZSIsIm1vZGUiOiJzZWxmX3NpZ24iLCJwYXJlbnRfdmVyc2lvbiI6bnVsbCwicHJldmlvdXNfcmVjb3JkX3NoYTI1NiI6bnVsbCwic2NoZW1hIjoiZmlsZXZlaWwucHJvdmVuYW5jZS5zaWduYXR1cmUudjIiLCJzZXF1ZW5jZSI6MCwidHJhbnNmZXJfdG9fa2V5X2lkIjpudWxsLCJ2ZXJzaW9uIjoidjAuNy4wLWJldGEuMiIsIndvcmtfaWQiOiJodHRwczovL2dpdGh1Yi5jb20vSi14LVovZmlsZXZlaWwvc291cmNlL2NyYXRlcy9maWxldmVpbC1lbmdpbmUvc3JjL3NvZnR3YXJlL2FldGhlcl9wYWNrYWdlLnJzIn0sInNpZ25hdHVyZXMiOlt7ImtleV9pZCI6Ijk5ZWE2M2VmY2NmZDBmZGJkNjhlMTZlZDhmMDNkMzM3ZjE1ZWMyZTRhNmEzZDY0ZTExZDcxNGVhMWU1NDI1MzMiLCJwdWJsaWNfa2V5X2hleCI6ImFkYjNlMTdjZDEyZjk1NmQwMDcwZTE2NjNmNTMxNTM3ZmNlZGY3MzA4ZDAxNjU4ZmVhNDU2ZmVlYThmN2ZiYzUiLCJzaWduYXR1cmVfaGV4IjoiNGViODQ2NmZiYWMzYzAzNzMxMzIwNGM1YzNmOTIwZmM3NWVhNDYzY2U1NTU3YjZmMDQ4MjZhODhkMTJiMDJmYTQwZWQyNGE2YTQ1MDc1NTIxOTc5OWRmNzcwN2FiMzczZTg1MGQ3NmMwODZlMzRkZDQzODgyMjE5Nzg5Y2U5MDIifV19XQ== FVPROV1-END
