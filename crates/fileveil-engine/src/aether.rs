// SPDX-License-Identifier: MPL-2.0
//! Native AetherLang 0.3.2 and 0.3.3. The caller never supplies executable code to the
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
        for (index, chunk) in self.pairs.as_chunks::<BLOCK>().0.iter().enumerate() {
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
        if Self::parse(observed)? != *self {
            return Ok(json!({"state":"structure_mismatch","blocks":0}));
        }
        let base = self.normalized(original)?;
        let sample = self.normalized(observed)?;
        if base[..self.locations] != sample[..self.locations] {
            return Ok(json!({"state":"structure_mismatch","blocks":0}));
        }
        // Source-map changes alter the signed bytes, even when all gate
        // positions still carry the expected order fingerprint.
        let map_changed = base[self.locations..] != sample[self.locations..];
        let pad = Self::pad(original);
        let mut maximum = 0.0f64;
        let mut mismatches = 0u32;
        let mut matching_symbols = 0;
        for (index, chunk) in self.pairs.as_chunks::<BLOCK>().0.iter().enumerate() {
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
        let state = if mismatches == 0 && !map_changed {
            "exact"
        } else if matching_symbols == chunks {
            "candidate_only"
        } else {
            "mismatch"
        };
        Ok(
            json!({"method":"fileveil.qisa.order.h16.v1","state":state,"blocks":chunks,
            "matching_symbols":matching_symbols,"source_map_changed":map_changed,"changed_order_bits":mismatches,"error_radius_per_block":2,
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
    fn fixture(count: u32, jump: bool) -> Vec<u8> {
        let mut ops = vec![(11, 0), (11, 1), (12, 0), (12, 1)];
        if jump {
            ops.push((15, 5));
        }
        for _ in 0..count {
            ops.extend([(1, 0), (1, 1)]);
        }
        ops.extend([(18, 0), (16, 0), (16, 1), (17, 0), (17, 1), (20, 0)]);
        let words = ops.len() as u32;
        let mut data = vec![0x31495141, 1, 32 + words * 24, 2, 0, words, 0, 0];
        for (op, idx) in ops {
            data.extend([op, idx, 0, 0]);
        }
        for i in 0..words {
            data.extend([i + 1, 1]);
        }
        data.into_iter().flat_map(u32::to_le_bytes).collect()
    }

    #[test]
    fn bounded_qisa_rejects_malformed_images_and_preserves_control_flow() {
        let sample = fixture(16, false);
        let layout = Layout::parse(&sample).unwrap();
        assert_eq!(layout.stats()["fingerprint_bits"], 4);
        let issued = layout.issue(&sample, 3).unwrap();
        assert_eq!(
            layout.signal(&sample, &issued, 3).unwrap()["state"],
            "exact"
        );
        assert_eq!(
            layout.signal(&sample, &issued, 5).unwrap()["state"],
            "mismatch"
        );
        let mut copy = issued.clone();
        for i in [0, 1] {
            layout.swap(&mut copy, layout.pairs[i]).unwrap();
        }
        assert_eq!(
            layout.signal(&sample, &copy, 3).unwrap()["state"],
            "candidate_only"
        );
        let mut changed = issued.clone();
        changed[layout.locations..].fill(0);
        assert_eq!(
            layout.signal(&sample, &changed, 3).unwrap()["state"],
            "candidate_only"
        );
        let mut wrong = issued.clone();
        wrong[32 + 4 * 16] = 2;
        assert_eq!(
            layout.signal(&sample, &wrong, 3).unwrap()["state"],
            "structure_mismatch"
        );
        for bytes in [fixture(15, false), fixture(64, true)] {
            let short = Layout::parse(&bytes).unwrap();
            assert_eq!(short.stats()["fingerprint_bits"], 0);
            assert_eq!(short.issue(&bytes, 5).unwrap(), bytes);
        }
        for i in [0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44] {
            let mut bad = sample.clone();
            bad[i..i + 4].fill(0xff);
            assert!(Layout::parse(&bad).is_err(), "offset {i}");
        }
        assert!(Layout::parse(&sample[..sample.len() - 1]).is_err());
        assert!(Layout::parse(&sample[..31]).is_err());
        assert!(Layout::parse(&vec![0u8; 2_097_185]).is_err());
        let wide = fixture(270, false);
        let max = Layout::parse(&wide).unwrap();
        assert_eq!(max.stats()["fingerprint_bits"], 64);
        let copy = max.issue(&wide, u64::MAX).unwrap();
        assert_eq!(
            max.signal(&wide, &copy, u64::MAX).unwrap()["state"],
            "exact"
        );
    }

    #[test]
    fn adk_header_and_sdk_digest_checked_even_for_unaligned_data() {
        let mut image: Vec<u8> = [0x314b4441u32, 1, 2, 64, 1, 1, 3, 0, 0, 0, 0, 0]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        image.extend(b"abc");
        image.extend(Sha256::digest(&image));
        let mut unaligned = vec![0];
        unaligned.extend(&image);
        assert_eq!(device(&unaligned[1..]).unwrap()["backend"], "metal");
        for i in [0, 4, 8, 12, 16, 20, 24, 28, 40, 48, 60] {
            let mut bad = image.clone();
            bad[i] ^= 0x80;
            assert!(device(&bad).is_err());
        }
        assert!(device(b"ADK1").is_err());
    }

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

// FVPROV1 15755 W3siYm9keSI6eyJhY3Rvcl9rZXlfaWQiOiI5OWVhNjNlZmNjZmQwZmRiZDY4ZTE2ZWQ4ZjAzZDMzN2YxNWVjMmU0YTZhM2Q2NGUxMWQ3MTRlYTFlNTQyNTMzIiwiYWxnb3JpdGhtIjoiRWQyNTUxOSIsImF1dGhvciI6IkoteC1aL0ZpbGVWZWlsIiwiY29udGVudF9zaGEyNTYiOiJlNTYxZGFhMTIyN2UwNTI3OGVhMmViMTM0NWY1MGZiMzJiOGYxMWU0NGU1MGIxY2VlNGE0NmM1MzJmYzllYTBjIiwiY29weV9pZCI6InYwLjcuMC1iZXRhLjIiLCJjcmVhdGVkX2F0IjoiMjAyNi0xMi0yMyIsImVkaXRpb24iOiJiZXRhIiwiaXNzdWVyX3BvbGljeSI6bnVsbCwia2luZCI6ImNyZWF0ZSIsIm1vZGUiOiJzZWxmX3NpZ24iLCJwYXJlbnRfdmVyc2lvbiI6bnVsbCwicHJldmlvdXNfcmVjb3JkX3NoYTI1NiI6bnVsbCwic2NoZW1hIjoiZmlsZXZlaWwucHJvdmVuYW5jZS5zaWduYXR1cmUudjIiLCJzZXF1ZW5jZSI6MCwidHJhbnNmZXJfdG9fa2V5X2lkIjpudWxsLCJ2ZXJzaW9uIjoidjAuNy4wLWJldGEuMiIsIndvcmtfaWQiOiJodHRwczovL2dpdGh1Yi5jb20vSi14LVovZmlsZXZlaWwvc291cmNlL2NyYXRlcy9maWxldmVpbC1lbmdpbmUvc3JjL2FldGhlci5ycyJ9LCJzaWduYXR1cmVzIjpbeyJrZXlfaWQiOiI5OWVhNjNlZmNjZmQwZmRiZDY4ZTE2ZWQ4ZjAzZDMzN2YxNWVjMmU0YTZhM2Q2NGUxMWQ3MTRlYTFlNTQyNTMzIiwicHVibGljX2tleV9oZXgiOiJhZGIzZTE3Y2QxMmY5NTZkMDA3MGUxNjYzZjUzMTUzN2ZjZWRmNzMwOGQwMTY1OGZlYTQ1NmZlZWE4ZjdmYmM1Iiwic2lnbmF0dXJlX2hleCI6IjlkMTMzNmY2NzdlYTU0ZjgwNTY2NWNjZjdmNWY3NzE2Y2NmNjZiOTBhZjA1ZGJlZjQ4MWY3NDFiZjYwMGE0M2ZhMzU4ZDExNzA0MDljZDNlYmQ4ZWMzOTIyNmI1NDE2NjYzNzI3Y2IxZDVmYzA1ZjNkNjgxMzhmMjFlMzE1ODAxIn1dfV0= FVPROV1-END
