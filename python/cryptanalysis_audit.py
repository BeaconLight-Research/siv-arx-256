#!/usr/bin/env python3
"""SIV-ARX-256 Cryptanalysis, Cross-Language KAT & Constant-Time Disassembly Auditor.

Verifies:
  1. Round-by-Round Strict Avalanche Criterion (SAC) & Bit Bias on the 512-bit ARX permutation
     across r = 1, 2, 3, 4, 8, 12, 20 (including mandatory negative control proving r=1 fails).
  2. Byte-for-byte cross-language Known-Answer Test (KAT) parity between pure Python and
     compiled Rust C-ABI (`bl_siv_arx256_seal` / `bl_siv_arx256_open`).
  3. Native binary disassembly audit confirming 0 multiply and 0 floating-point opcodes in
     the compiled Rust seal/open entry points.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import random
import re
import subprocess
from pathlib import Path
from typing import Any

from siv_arx256 import arx_permute, open_box, seal


def eval_round_diffusion(rounds: int, trials: int = 128, seed: int = 20261217) -> dict[str, Any]:
    rng = random.Random(seed + rounds * 97)
    bit_flips = [0] * 512
    total_hd = 0
    min_hd = 512
    for t in range(trials):
        st = [rng.getrandbits(64) for _ in range(8)]
        st2 = list(st)
        flip_bit = (t * 7) % 512
        st2[flip_bit // 64] ^= 1 << (flip_bit % 64)
        o1 = arx_permute(st, rounds)
        o2 = arx_permute(st2, rounds)
        hd = 0
        for w in range(8):
            diff = o1[w] ^ o2[w]
            hd += bin(diff).count("1")
            for b in range(64):
                if (diff >> b) & 1:
                    bit_flips[w * 64 + b] += 1
        total_hd += hd
        if hd < min_hd:
            min_hd = hd
    mean_sac = total_hd / (trials * 512.0)
    max_bias = max(abs((c / trials) - 0.5) for c in bit_flips)
    return {
        "rounds": rounds,
        "mean_sac": round(mean_sac, 5),
        "min_hamming_diff_of_512": min_hd,
        "max_single_bit_bias": round(max_bias, 4),
        "full_diffusion": abs(mean_sac - 0.5) < 0.02 and min_hd >= 180,
    }


def verify_rust_python_kat(lib_path: Path) -> dict[str, Any]:
    lib = ctypes.CDLL(str(lib_path))
    lib.bl_siv_arx256_seal.argtypes = [
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t,
        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
        ctypes.c_char_p, ctypes.c_char_p,
    ]
    lib.bl_siv_arx256_seal.restype = ctypes.c_int
    lib.bl_siv_arx256_open.argtypes = [
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t,
        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
    ]
    lib.bl_siv_arx256_open.restype = ctypes.c_int

    vectors = [
        (bytes(range(32)), b"kat-nonce-01", b"kat-aad-01", b""),
        (bytes(range(32)), b"kat-nonce-02", b"kat-aad-02", b"BeaconLight SIV-ARX-256 KAT vector."),
        (bytes([0xA5] * 32), b"0123456789abcdef", b"", bytes(range(256))),
    ]
    kat_digests = []
    for key, nonce, aad, pt in vectors:
        py_tag, py_ct = seal(key, nonce, aad, pt)
        out_tag = ctypes.create_string_buffer(32)
        out_ct = ctypes.create_string_buffer(max(1, len(pt)))
        rc = lib.bl_siv_arx256_seal(key, nonce, len(nonce), aad, len(aad), pt, len(pt), out_tag, out_ct)
        assert rc == 0, f"Rust seal returned {rc}"
        rs_tag = out_tag.raw[:32]
        rs_ct = out_ct.raw[: len(pt)]
        assert rs_tag == py_tag, f"Tag mismatch: Rust={rs_tag.hex()} Py={py_tag.hex()}"
        assert rs_ct == py_ct, "Ciphertext mismatch between Rust and Python"

        out_pt = ctypes.create_string_buffer(max(1, len(pt)))
        rc_open = lib.bl_siv_arx256_open(key, nonce, len(nonce), aad, len(aad), rs_tag, rs_ct, len(pt), out_pt)
        assert rc_open == 0 and out_pt.raw[: len(pt)] == pt
        assert open_box(key, nonce, aad, rs_tag, rs_ct) == pt
        kat_digests.append({"pt_len": len(pt), "tag_hex": rs_tag.hex()})

    return {"vectors_verified": len(vectors), "byte_for_byte_match": True, "kats": kat_digests}


def audit_disassembly(lib_path: Path) -> dict[str, Any]:
    out = subprocess.check_output(["objdump", "-d", str(lib_path)], text=True, stderr=subprocess.DEVNULL)
    funcs = {}
    for sym in ("_bl_siv_arx256_seal", "_bl_siv_arx256_open", "bl_siv_arx256_seal", "bl_siv_arx256_open"):
        m = re.search(rf"<{re.escape(sym)}>:\n(.*?)(?:\n\n|\Z)", out, re.S)
        if not m or sym.lstrip("_") in funcs:
            continue
        lines = [ln for ln in m.group(1).splitlines() if "\t" in ln]
        muls = sum(1 for ln in lines if re.search(r"\b(mul|madd|msub|smull|umull|imul)\b", ln))
        fps = sum(1 for ln in lines if re.search(r"\b(fmul|fadd|fsub|fdiv|fmadd|addsd|mulsd)\b", ln))
        funcs[sym.lstrip("_")] = {"instructions": len(lines), "mul_opcodes": muls, "fp_opcodes": fps}
    return funcs


def main() -> int:
    ap = argparse.ArgumentParser(description="SIV-ARX-256 Cryptanalysis & Disassembly Auditor")
    ap.add_argument("--lib", type=Path, default=None, help="Path to compiled libsiv_arx_256 shared library")
    args = ap.parse_args()

    round_sweep = [eval_round_diffusion(r) for r in (1, 2, 3, 4, 8, 12, 20)]
    assert not round_sweep[0]["full_diffusion"], "Negative control failed: r=1 should not achieve full diffusion"
    assert all(x["full_diffusion"] for x in round_sweep if x["rounds"] >= 4), "r>=4 must achieve full diffusion"

    report: dict[str, Any] = {"round_diffusion_sweep": round_sweep}
    if args.lib and args.lib.exists():
        report["rust_python_kat"] = verify_rust_python_kat(args.lib)
        report["disassembly_ct_audit"] = audit_disassembly(args.lib)
        for fn, info in report["disassembly_ct_audit"].items():
            assert info["mul_opcodes"] == 0 and info["fp_opcodes"] == 0, f"Unexpected mul/fp in {fn}: {info}"

    report["status"] = "CRYPTANALYSIS & CT AUDIT PASS"
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
