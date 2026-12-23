// SPDX-License-Identifier: MPL-2.0
//! Native AetherLang 0.3.2. The caller never supplies executable code to the
//! simulator. It receives only a 16-bit table derived from the gate order.
use fileveil_core::{Error, Result};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

unsafe extern "C" {
    fn fv_aether_correlation(x: *const f64, y: *const f64, n: u64, out: *mut f64) -> i32;
    fn fv_aether_device(data: *const u8, len: u64, backend: i32) -> i32;
    fn fv_aether_pairs(bytes: *const u8, len: u64, positions: *mut u32, capacity: u32) -> i32;
    fn fv_aether_word(symbol: u32) -> u32;
    fn fv_aether_spectrum(word: u32, out: *mut f64, count: u32) -> i32;
}

/// The native SDK verifies the ADK header, binding layout and image digest.
/// A package's inner data may start on an unaligned byte boundary.
pub(crate) fn device(data: &[u8]) -> Result<Value> {
    let backend = word(data, 8)? as i32;
    let fail = || Error::Verification("Invalid AetherLang ADK1 device image".into());
    if !(81..=16_777_296).contains(&data.len()) || !(2..=4).contains(&backend) {
        return Err(fail());
    }
    let mut aligned = Zeroizing::new(vec![0u64; data.len().div_ceil(8)]);
    for (v, bytes) in aligned.iter_mut().zip(data.chunks(8)) {
        let mut b = [0u8; 8];
        b[..bytes.len()].copy_from_slice(bytes);
        *v = u64::from_ne_bytes(b);
    }
    // SAFETY: a private, aligned copy covers the entire declared slice and
    // remains alive for the synchronous, read-only SDK validator.
    if unsafe { fv_aether_device(aligned.as_ptr().cast(), data.len() as u64, backend) } != 0
        || Sha256::digest(&data[..data.len() - 32])[..] != data[data.len() - 32..]
    {
        return Err(fail());
    }
    Ok(
        json!({"schema":"aether.adk.v1","sdk_validation":"valid","device_image_sha256":"valid",
             "backend":match backend{2=>"metal",3=>"vulkan",_=>"cuda"},"input_executed":false}),
    )
}

pub(crate) fn correlation(a: &[f64], b: &[f64]) -> Option<f64> {
    if a.len() != b.len() || a.len() < 16 {
        return None;
    }
    let mut v = 0.0;
    // SAFETY: equal-length borrowed slices, one disjoint output. The Aether
    // routine never writes its inputs or keeps any pointer after returning.
    let rc = unsafe { fv_aether_correlation(a.as_ptr(), b.as_ptr(), a.len() as u64, &mut v) };
    (rc == 0 && v.is_finite()).then(|| v.clamp(-1.0, 1.0))
}

const MAX_PAIRS: usize = 256;
const BLOCK: usize = 16;
fn invalid() -> Error {
    Error::Verification("Invalid or unsupported QISA v1 image".into())
}

#[derive(Debug, PartialEq)]
pub(crate) struct Layout {
    pairs: Vec<usize>,
    locations: usize,
    qubits: u32,
    words: usize,
    constants: usize,
}

fn word(input: &[u8], at: usize) -> Result<u32> {
    input
        .get(at..at + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(invalid)
}
fn wire(input: &[u8], i: usize) -> Result<u32> {
    word(input, 32 + i * 16 + 4)
}

impl Layout {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        if !(32..=2_097_184).contains(&bytes.len())
            || bytes.get(..4) != Some(b"AQI1")
            || word(bytes, 4)? != 1
            || word(bytes, 8)? as usize != bytes.len()
            || word(bytes, 28)? != 0
        {
            return Err(invalid());
        }
        let qubits = word(bytes, 12)?;
        let words = word(bytes, 20)? as usize;
        let constants = word(bytes, 24)? as usize;
        if qubits > 31
            || word(bytes, 16)? > 32
            || !(1..=65536).contains(&words)
            || constants > 65536
            || 32 + 24 * words + 8 * constants != bytes.len()
        {
            return Err(invalid());
        }
        let locations = 32 + words * 16 + constants * 8;
        let mut offsets = [0u32; MAX_PAIRS];
        // SAFETY: qisa_load copies a bounded, length-checked input. Positions
        // are written only up to the passed array size, never into the image.
        let n = unsafe {
            fv_aether_pairs(
                bytes.as_ptr(),
                bytes.len() as u64,
                offsets.as_mut_ptr(),
                MAX_PAIRS as u32,
            )
        };
        let mut pairs = Vec::new();
        for &entry in offsets.get(..n as usize).ok_or_else(invalid)? {
            let i = entry as usize;
            if i >= words - 1 || pairs.last().is_some_and(|&p| i < p + 2) {
                return Err(invalid());
            }
            let a = 32 + i * 16;
            if !(1..=7).contains(&word(bytes, a)?)
                || word(bytes, a)? != word(bytes, a + 16)?
                || word(bytes, a + 12)? != word(bytes, a + 28)?
                || wire(bytes, i)? == wire(bytes, i + 1)?
            {
                return Err(invalid());
            }
            pairs.push(i);
        }
        Ok(Self {
            pairs,
            locations,
            qubits,
            words,
            constants,
        })
    }

    pub(crate) fn stats(&self) -> Value {
        json!({"schema":"aether.qisa.v1","qubits":self.qubits,"words":self.words,
            "constant_slots":self.constants,"eligible_pairs_capped":self.pairs.len(),
            "fingerprint_bits":self.pairs.len()/BLOCK*4,"capacity_limit_bits":64,
            "sdk_validation":"valid","input_executed":false})
    }

    fn swap(&self, data: &mut [u8], pc: usize) -> Result<()> {
        // Move the instruction's source location with it. Never change the
        // constants, header, length, wire targets or source mapping per gate.
        for (base, stride) in [(32, 16), (self.locations, 8)] {
            let start = base + stride * pc;
            let (a, b) = data
                .get_mut(start..start + 2 * stride)
                .ok_or_else(invalid)?
                .split_at_mut(stride);
            a.swap_with_slice(b);
        }
        Ok(())
    }
    fn set_order(&self, bytes: &mut [u8], idx: usize, descending: bool) -> Result<()> {
        if (wire(bytes, idx)? > wire(bytes, idx + 1)?) != descending {
            self.swap(bytes, idx)?;
        }
        Ok(())
    }
    fn normalized(&self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut canonical = Zeroizing::new(bytes.to_vec());
        for i in self.pairs.iter().take(self.pairs.len() / BLOCK * BLOCK) {
            self.set_order(&mut canonical, *i, false)?;
        }
        Ok(canonical)
    }
    fn pad(bytes: &[u8]) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"FileVeil QISA order mask v1\0")
            .chain_update(bytes)
            .finalize()
            .into()
    }

    pub(crate) fn issue(&self, original: &[u8], witness: u64) -> Result<Vec<u8>> {
        let mut copy = original.to_vec();
        let pad = Self::pad(original);
        for (index, chunk) in self.pairs.chunks_exact(BLOCK).enumerate() {
            let symbol = ((witness >> (index * 4)) & 15) as u32;
            // SAFETY: pure scalar function, symbol is in [0,15].
            let code = unsafe { fv_aether_word(symbol) };
            if code != reference_word(symbol) as u32 {
                return Err(Error::Verification("Aether order encoder mismatch".into()));
            }
            let order = code as u16 ^ u16::from_le_bytes([pad[2 * index], pad[2 * index + 1]]);
            for (offset, &slot) in chunk.iter().enumerate() {
                self.set_order(&mut copy, slot, order & (1 << offset) != 0)?;
            }
        }
        if Self::parse(&copy)? != *self || self.normalized(original)? != self.normalized(&copy)? {
            return Err(Error::Verification(
                "QISA pair transform changed program structure".into(),
            ));
        }
        Ok(copy)
    }

    /// Candidate evidence only. No probability or correlation result can
    /// override the signed byte digest or authorize publication.
    pub(crate) fn signal(&self, original: &[u8], observed: &[u8], witness: u64) -> Result<Value> {
        let chunks = self.pairs.len() / BLOCK;
        if chunks == 0 {
            return Ok(json!({"state":"insufficient_capacity","embedded":false,"blocks":0}));
        }
        if Self::parse(observed)? != *self
            || self.normalized(original)? != self.normalized(observed)?
        {
            return Ok(json!({"state":"structure_mismatch","blocks":0}));
        }
        let pad = Self::pad(original);
        let mut maximum = 0.0f64;
        let mut mismatches = 0u32;
        let mut matching_symbols = 0;
        for (index, chunk) in self.pairs.chunks_exact(BLOCK).enumerate() {
            let expected = ((witness >> (4 * index)) & 15) as u32;
            let mut bits = u16::from_le_bytes([pad[2 * index], pad[2 * index + 1]]);
            for (j, &pc) in chunk.iter().enumerate() {
                if wire(observed, pc)? > wire(observed, pc + 1)? {
                    bits ^= 1 << j;
                }
            }
            let (symbol, err) = decode(bits)?;
            maximum = maximum.max(err);
            mismatches += (bits ^ reference_word(expected)).count_ones();
            if symbol == Some(expected) {
                matching_symbols += 1;
            }
        }
        let state = if mismatches == 0 {
            "exact"
        } else if matching_symbols == chunks {
            "candidate_only"
        } else {
            "mismatch"
        };
        Ok(
            json!({"method":"fileveil.qisa.order.h16.v1","state":state,"blocks":chunks,
            "matching_symbols":matching_symbols,"changed_order_bits":mismatches,"error_radius_per_block":2,
            "quantum_check":{"qubits":4,"signed_amplitudes_checked":chunks*16,"max_abs_error":maximum,
            "backend":"aetherlang_cpu_state_vector"},"authority":"signed_file_digest_only"}),
        )
    }
}

fn reference_word(s: u32) -> u16 {
    (0..16u32).fold(0u16, |word, i| {
        word | ((((s & i).count_ones() & 1) as u16) << i)
    })
}
fn decode(bits: u16) -> Result<(Option<u32>, f64)> {
    let mut out = [0.0f64; 16];
    // SAFETY: the runtime owns a fixed four-qubit state, writes exactly
    // sixteen amplitudes on success, and releases it before returning.
    if unsafe { fv_aether_spectrum(bits as u32, out.as_mut_ptr(), 16) } != 0 {
        return Err(Error::Verification(
            "Aether state-vector check failed".into(),
        ));
    }
    let mut best = None;
    let mut max_error = 0.0f64;
    for (index, &a) in out.iter().enumerate() {
        let d = (bits ^ reference_word(index as u32)).count_ones();
        let error = (a - (1.0 - d as f64 / 8.0)).abs();
        if !error.is_finite() || error > 1e-10 {
            return Err(Error::Verification(
                "QISA spectrum disagrees with integer control".into(),
            ));
        }
        max_error = max_error.max(error);
        // Midpoint between distance 2 (0.75) and distance 3 (0.625).
        if a > 0.6875 {
            best = Some(index as u32);
        }
    }
    Ok((best, max_error))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_spectrum_matches_integer_control_and_inversion_is_rejected() {
        for s in 0..16 {
            let code = reference_word(s);
            assert_eq!(decode(code).unwrap().0, Some(s));
            assert_eq!(decode(!code).unwrap().0, None);
            for i in 0..16 {
                for j in i..16 {
                    let damaged = code ^ (1 << i) ^ (if j == i { 0 } else { 1 << j });
                    assert_eq!(decode(damaged).unwrap().0, Some(s));
                }
            }
        }
        for bits in 0..=u16::MAX {
            decode(bits).unwrap();
        }
    }
}
