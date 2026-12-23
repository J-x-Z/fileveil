#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Aether SDK integration and independent receipt, AEAD and QISA checks.

Uses cryptography and PyNaCl only for tests. All keys, inputs and issued
files are temporary. The only circuits run here are generated below.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import subprocess
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt
from crypto_oracle import canonical, derive, inspect_packet, strict_object


def digest(data):
    return hashlib.sha256(data).hexdigest()


def frame(data):
    length, = struct.unpack_from("<I", data)
    assert 0 < length <= 66048 and length + 4 < len(data)
    json_bytes = data[4:4 + length]
    obj = json.loads(json_bytes, object_pairs_hook=strict_object)
    assert canonical(obj) == json_bytes
    return obj, data[4 + length:]


def signature(obj, domain, trusted):
    sig, body = obj["signature"], obj["body"]
    pub = bytes.fromhex(sig["public_key_hex"])
    assert digest(pub) == trusted["key_id"] == sig["key_id"]
    assert pub.hex() == trusted["ed25519_hex"]
    Ed25519PublicKey.from_public_bytes(pub).verify(bytes.fromhex(sig["signature_hex"]), domain + canonical(body))
    return body


def decrypt(data, key, trusted):
    assert data[:8] == b"FVAE01\0\0"
    envelope, encrypted = frame(data[8:])
    body = signature(envelope, b"FileVeil Aether asset signature v1\0", trusted)
    assert body["schema"] == "fileveil.aether.asset.v1" and body["protection"] == "XChaCha20Poly1305"
    assert digest(encrypted) == body["payload_sha256"]
    material = derive(key.read_bytes()[-32:], b"FileVeil Aether asset XChaCha20Poly1305 v1\0")
    plain = crypto_aead_xchacha20poly1305_ietf_decrypt(encrypted, b"FileVeil Aether authenticated payload v1\0",
                                                      bytes.fromhex(body["nonce_hex"]), material)
    meta, original = frame(plain)
    identity = inspect_packet(bytes.fromhex(meta["packet_hex"]), key)
    assert identity["key_id"] == trusted["key_id"] and identity["decoded"]
    assert identity["input_sha256"] == digest(original)
    return original, meta["issued_sha256"], identity


def circuit(rounds):
    seq = ["fn kernel(theta:f64,phi:f64) {", "let q:QReg=qreg(8);", "init(q);"]
    for layer in range(rounds):
        for op, angle in (("ry", "theta"), ("rz", "phi")):
            seq.extend(f"{op}(q[{i}],{angle});" for i in range(8))
        seq.extend(f"cx(q[{i}],q[{(i + 1) % 8}]);" for i in range(layer % 2, 8, 2))
    return "\n".join(seq + ["suspend();", "reset(q);", "qfree(q);", "}", ""])


def gate_pairs(data):
    magic, ver, size, wires, bits, words, angles, flags = struct.unpack_from("<8I", data)
    assert (magic, ver, size, wires, bits, flags) == (0x31495141, 1, len(data), 8, 0, 0)
    assert 32 + words * 24 + angles * 8 == size
    instructions = list(struct.iter_unpack("<4I", data[32:32 + words * 16]))
    # Independent fixture oracle, based on eight adjacent rotations per layer.
    pairs = []
    for start in range(16, words - 18, 20):
        for pos in range(start, start + 16, 2):
            a, b = instructions[pos:pos + 2]
            assert a[0] == b[0] and a[0] in (6, 7) and a[3] == b[3] and a[1] != b[1]
            pairs.append((pos, int(a[1] > b[1])))
    return pairs, 32 + words * 16 + angles * 8


def decode(original, issued):
    pairs, _ = gate_pairs(issued)
    mask = hashlib.sha256(b"FileVeil QISA order mask v1\0" + original).digest()
    recovered, errors = 0, []
    for block in range(len(pairs) // 16):
        values = pairs[block * 16:block * 16 + 16]
        observed = sum(bit << index for index, (_, bit) in enumerate(values))
        observed ^= int.from_bytes(mask[2 * block:2 * block + 2], "little")
        distances = []
        for symbol in range(16):
            expected = sum(((symbol & i).bit_count() & 1) << i for i in range(16))
            distances.append((expected ^ observed).bit_count())
        errors.append(min(distances))
        if min(distances) > 2 or distances.count(min(distances)) != 1:
            return None, errors
        recovered |= distances.index(min(distances)) << (4 * block)
    return recovered, errors


def swap(data, indexes):
    pairs, source_map = gate_pairs(data)
    result = bytearray(data)
    for index in indexes:
        pos, _ = pairs[index]
        for offset, width in ((32, 16), (source_map, 8)):
            i = offset + width * pos
            result[i:i + 2 * width] = result[i + width:i + 2 * width] + result[i:i + width]
    return bytes(result)


def runtime_pin(operation, command, directory, sdk, receipt, issued, original, changed):
    # This probe accepts only the generated fixture in this temporary directory.
    # It reads a byte beyond the expected length and checks the actual buffer.
    out = directory / "asset_pin.aeth"
    args = ("software", "pin", receipt, "--trusted-keys", "anchors.json", "-o", out)
    operation(*args, "--reference", changed, status="failed")
    assert not out.exists()
    info = operation(*args, "--reference", issued)["software"]["aether"]
    assert info["trust"] == "trusted" and info["published"] == "aether_asset_pin"
    data = issued.read_bytes()
    assert len(data) < 32768 and info["runtime"]["size_bytes"] == len(data)
    assert "aether-test-private" not in out.read_text(encoding="utf-8")
    program = """use asset_pin::fileveil_asset_matches;
use fs::{File,file_open_read,file_close,file_read_all,file_error,file_eof};
fn main(argc:i32,argv:**u8)->i32 {
    if argc!=2 {return 10;}
    let mut file:File=file_open_read(argv[1]);
    if !file.is_open {return 11;}
    let mut bytes:[u8;32768]=[0;32768];
    let data:*u8=&mut bytes[0] as *u8;
    let n:u64=file_read_all(&mut file as *File,data,32768);
    let ok:bool=!file_error(&mut file as *File) && file_eof(&mut file as *File);
    if !file_close(&mut file as *File) || !ok {return 12;}
    if fileveil_asset_matches(0 as *u8,n) {return 13;}
    if !fileveil_asset_matches(data,n) {return 5;}
    data[n-1]=data[n-1]^1;
    if fileveil_asset_matches(data,n) {return 14;}
    return 0;
}
"""
    (directory / "check.aeth").write_text(program, encoding="utf-8")
    app = directory / ("pin_check.exe" if sys.platform == "win32" else "pin_check")
    command(sdk / "aethc", "build", "check.aeth", "--backend", "llvm", "-O2", "-o", app)
    short, extra = directory / "short.aqi", directory / "extra.aqi"
    short.write_bytes(data[:-1])
    extra.write_bytes(data + b"x")
    for path, expected in [(issued, 0), (original, 5), (changed, 5), (short, 5), (extra, 5)]:
        result = subprocess.run([app, path], cwd=directory, capture_output=True, timeout=20)
        assert result.returncode == expected, (path.name, result.returncode)
    return {"accepted_issued": True, "rejected": ["null", "original", "other_order", "shorter", "longer", "buffer_changed"],
            "native_binary_bytes": app.stat().st_size, "module_bytes": out.stat().st_size}


def run(fv, sdk, directory, copies, backends):
    def command(*args):
        result = subprocess.run(args, cwd=directory, capture_output=True, timeout=120)
        if result.returncode:
            raise RuntimeError((str(args[0]), result.returncode, result.stderr[:360]))
        return result.stdout

    def operation(*args, status="verified_within_scope"):
        p = subprocess.run([fv, "--json", *args], cwd=directory, capture_output=True, timeout=60)
        report = json.loads(p.stdout)
        assert report["result"] == status, (args[0:2], report["result"], report.get("warnings", [])[:1])
        # The established CLI uses exit 4 for both incomplete and failed checks.
        assert p.returncode == {"verified_within_scope": 0, "partially_verified": 4, "failed": 4}[status]
        return report["advanced"]

    assert command(sdk / "aethc", "-V").strip() == b"aethc 0.3.2"
    owner = directory / "owner.key"
    trust = operation("heritage-keygen", "-o", owner)["heritage"]["public_key"]
    (directory / "anchors.json").write_text(json.dumps([trust]), encoding="utf-8")
    (directory / "kernel.aeth").write_text(circuit(32), encoding="utf-8")
    original = directory / "kernel.aqi"
    command(sdk / "jxz", "qisa", "build", "kernel.aeth", original, "0.432", "-0.328")
    raw = original.read_bytes()
    assert len(gate_pairs(raw)[0]) == 256
    job = {"terms": [{"pauli": p} for p in ("ZIIIIIII", "XIIIIIII", "IIIIIIIY", "IIIIIIZZ",
                                           "IIIIIIXY", "ZZZZZZZZ", "XXXXXXXX", "YYYYYYYY")],
           "slots": [0, 1], "bindings": [[0.432, -0.328], [0, 0], [0.3, 0.1], [0.61, -0.4],
                                         [-2.1, 1.1], [0.81, -0.01], [1.3, 2.8], [-0.7, -1.12]]}
    (directory / "job.json").write_text(json.dumps(job), encoding="utf-8")

    def observe(backend, path):
        result = json.loads(command(sdk / "jxz", "qisa", "observe", backend, path, "job.json"))
        assert result["backend"] == backend
        return [v for row in result["results"] for v in row["terms"]]

    baseline = {b: observe(b, original) for b in backends}
    deltas = {b: [] for b in backends}
    observed = set()
    damaged, negatives = 0, 0
    for i in range(copies):
        mark = directory / f"{i}.fva"
        issued = directory / f"{i}.aqi"
        proof = directory / f"{i}.fvap"
        private = ["--key", owner]
        operation("software", "mark", original, "--encrypt", *private, "--work-id", "aether-test-private",
                  "--copy-id", f"copy-{i}", "-o", mark)
        operation("software", "extract", mark, *private, "-o", issued)
        operation("software", "proof", mark, *private, "-o", proof)
        locked = operation("software", "verify", mark, status="partially_verified")
        assert not locked["software"]["aether"]["payload_verified"]
        check = operation("software", "verify", proof, "--trusted-keys", "anchors.json", "--reference", issued)
        assert check["software"]["aether"]["trust"] == "trusted"
        issued_bytes = issued.read_bytes()
        clear, expected_hex, identity = decrypt(mark.read_bytes(), owner, trust)
        assert clear == raw and digest(issued_bytes) == expected_hex and len(issued_bytes) == len(raw)
        cert = proof.read_bytes()
        assert cert[:8] == b"FVAP01\0\0" and b"aether-test-private" not in cert
        body = signature(json.loads(cert[8:], object_pairs_hook=strict_object),
                         b"FileVeil Aether issued asset receipt v1\0", trust)
        assert body["issued_sha256"] == expected_hex and body["identity_packet_sha256"] == identity["packet_sha256"]
        assert body["schema"] == "fileveil.aether.issued.v1"
        witness = int(identity["witness_hex"], 16)
        label, errs = decode(raw, issued_bytes)
        assert label == witness and errs == [0] * 16
        assert expected_hex not in observed
        observed.add(expected_hex)
        for backend in backends:
            marked = observe(backend, issued)
            assert len(marked) == len(baseline[backend]) == 64
            differences = [abs(x - y) for x, y in zip(baseline[backend], marked)]
            assert all(d <= (1e-11 if backend == "cpu" else 1e-5) for d in differences)
            deltas[backend].extend(differences)
        # The observed order still identifies this label, but authentication must fail.
        changed = swap(issued_bytes, [j for j in range(256) if j % 16 in (0, 3)])
        assert decode(raw, changed) == (witness, [2] * 16)
        test = directory / "modified.aqi"
        test.write_bytes(changed)
        verdict = operation("software", "verify", mark, *private, "--reference", test, status="failed")
        evidence = verdict["software"]["aether"]["reference"]
        assert not evidence["issued_bytes_match"] and evidence["fingerprint"]["state"] == "candidate_only"
        damaged += 1
        comparison = original if not i else directory / f"{i - 1}.aqi"
        operation("software", "verify", proof, "--reference", comparison, status="failed")
        negative = operation("software", "verify", mark, *private, "--reference", comparison, status="failed")
        assert negative["software"]["aether"]["reference"]["fingerprint"]["state"] == "mismatch"
        negatives += 1
        if not i:
            runtime = runtime_pin(operation, command, directory, sdk, proof, issued, original, test)
            restored = directory / "restored.aqi"
            operation("software", "clean", mark, *private, "-o", restored)
            assert restored.read_bytes() == raw
            src_map = gate_pairs(raw)[1]
            test.write_bytes(issued_bytes[:src_map] + b"\0" * (len(raw) - src_map))
            mapped = operation("software", "verify", mark, *private, "--reference", test, status="failed")
            assert mapped["software"]["aether"]["reference"]["fingerprint"]["source_map_changed"]
    assert original.read_bytes() == raw
    return {"schema": "fileveil.aether.check.v1", "sdk": "0.3.2", "circuit_sha256": digest(raw),
            "bytes": len(raw), "capacity_bits": 64, "distinct_issued": len(observed),
            "independent_decryptions_and_signed_receipts": copies, "clean_and_other_copy_rejections": negatives,
            "recovered_labels_with_two_order_errors_per_block_but_failed_integrity": damaged,
            "max_abs_delta": {b: max(values) for b, values in deltas.items()},
            "measurement_count": {b: len(values) for b, values in deltas.items()},
            "aether_runtime_pin": runtime,
            "scope": "one generated circuit, not a population false positive estimate"}


def main():
    if not __debug__:
        raise SystemExit("Assertions are required. Run Python without -O.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fileveil", type=Path, required=True)
    parser.add_argument("--sdk", type=Path, required=True, help="Trusted AetherLang 0.3.2 bin directory")
    parser.add_argument("--copies", type=int, default=4)
    parser.add_argument("--backends", type=str, nargs="+", choices=["cpu", "metal", "vulkan"], default=["cpu"])
    args = parser.parse_args()
    if not 1 <= args.copies <= 64:
        parser.error("copies must be in 1..64")
    with tempfile.TemporaryDirectory(prefix="fileveil-aether-check-") as tmp:
        results = run(args.fileveil.resolve(strict=True), args.sdk.resolve(strict=True), Path(tmp),
                      args.copies, list(dict.fromkeys(args.backends)))
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
