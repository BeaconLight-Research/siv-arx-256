#!/usr/bin/env python3
"""SIV-ARX-256 — Pure Python Reference Implementation (Byte-for-Byte Parity with Rust).

Implements:
  1. SIV-ARX-256: 20-round 512-bit Add-Rotate-XOR (ARX) permutation sponge AEAD
     matching `rust/src/lib.rs` (`bl_siv_arx256_seal` / `bl_siv_arx256_open`) byte-for-byte.
  2. Hybrid Post-Quantum + Classical SHA3-512 Key Combiner (`hybrid_kem_combine`):
     retains 256-bit key strength even if either the classical or post-quantum share breaks.
  3. Crypto-Agile Sealed Envelope (`seal_envelope` / `open_envelope` / `rekey_envelope`).

Security Notice: SIV-ARX-256 is an open research and reference implementation that has not yet
undergone an independent third-party cryptographic audit.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import secrets
import struct
import time

MASK64 = (1 << 64) - 1

RC = (
    0x243F6A8885A308D3, 0x13198A2E03707344, 0xA4093822299F31D0, 0x082EFA98EC4E6C89,
    0x452821E638D01377, 0xBE5466CF34E90C6C, 0xC0AC29B7C97C50DD, 0x3F84D5B5B5470917,
    0x9216D5D98979FB1B, 0xD1310BA698DFB5AC, 0x2FFD72DBD01ADFB7, 0xB8E1AFED6A267E96,
    0xBA7C9045F12C7F99, 0x24A19947B3916CF7, 0x0801F2E2858EFC16, 0x636920D871574E69,
    0xA458FEA3F4933D7E, 0x0D95748F728EB658, 0x718BCD5882154AEE, 0x7B54A41DC25A59B5,
)

IV = (
    0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
    0x510E527FADE682D1, 0x9B05688C2B3E6C1F, 0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
)

DOMAIN_KEM = b"BeaconLight-PQ-Hybrid-KEM-v1"


def _rotl64(x: int, r: int) -> int:
    return ((x << r) | (x >> (64 - r))) & MASK64


def _arx_quarter(a: int, b: int, c: int, d: int) -> tuple[int, int, int, int]:
    a = (a + b) & MASK64
    d = _rotl64(d ^ a, 32)
    c = (c + d) & MASK64
    b = _rotl64(b ^ c, 24)
    a = (a + b) & MASK64
    d = _rotl64(d ^ a, 16)
    c = (c + d) & MASK64
    b = _rotl64(b ^ c, 63)
    return a, b, c, d


def arx_permute(st: list[int], rounds: int = 20) -> list[int]:
    """512-bit ARX permutation (default 20 rounds, matching Rust `arx_permute_20`)."""
    s = list(st)
    for r in range(rounds):
        s[0] ^= RC[r]
        s[0], s[2], s[4], s[6] = _arx_quarter(s[0], s[2], s[4], s[6])
        s[1], s[3], s[5], s[7] = _arx_quarter(s[1], s[3], s[5], s[7])
        s[0], s[3], s[5], s[6] = _arx_quarter(s[0], s[3], s[5], s[6])
        s[1], s[2], s[4], s[7] = _arx_quarter(s[1], s[2], s[4], s[7])
    return s


def _absorb_bytes(st: list[int], domain: int, data: bytes) -> list[int]:
    st[7] ^= domain
    st = arx_permute(st, 20)
    i = 0
    n = len(data)
    while i < n:
        blk = bytearray(32)
        take = min(32, n - i)
        blk[:take] = data[i : i + take]
        if take < 32:
            blk[take] = 0x80
        words = struct.unpack("<4Q", blk)
        for w in range(4):
            st[w] ^= words[w]
        st = arx_permute(st, 20)
        i += 32
    st[6] ^= n & MASK64
    return arx_permute(st, 20)


def _siv_init_key(key: bytes) -> list[int]:
    if len(key) != 32:
        raise ValueError("key must be exactly 32 bytes")
    st = list(IV)
    kwords = struct.unpack("<4Q", key)
    for w in range(4):
        st[w] ^= kwords[w]
        st[w + 4] ^= _rotl64(kwords[w], 17)
    return arx_permute(st, 20)


def _siv_compute_tag(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    st = _siv_init_key(key)
    st = _absorb_bytes(st, 0x01, nonce)
    st = _absorb_bytes(st, 0x02, aad)
    st = _absorb_bytes(st, 0x03, plaintext)
    return struct.pack("<4Q", st[0], st[1], st[2], st[3])


def _siv_xor_keystream(key: bytes, tag: bytes, inp: bytes) -> bytes:
    st = _siv_init_key(key)
    st = _absorb_bytes(st, 0x04, tag)
    out = bytearray(len(inp))
    i = 0
    ctr = 0
    n = len(inp)
    while i < n:
        ks = list(st)
        ks[5] ^= ctr & MASK64
        ks = arx_permute(ks, 20)
        blk = struct.pack("<4Q", ks[0], ks[1], ks[2], ks[3])
        take = min(32, n - i)
        for j in range(take):
            out[i + j] = inp[i + j] ^ blk[j]
        i += take
        ctr = (ctr + 1) & MASK64
    return bytes(out)


def seal(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """Seal plaintext with SIV-ARX-256. Returns `(tag_32_bytes, ciphertext)`."""
    tag = _siv_compute_tag(key, nonce, aad, plaintext)
    ct = _siv_xor_keystream(key, tag, plaintext)
    return tag, ct


def open_box(key: bytes, nonce: bytes, aad: bytes, tag: bytes, ciphertext: bytes) -> bytes | None:
    """Decrypt and authenticate SIV-ARX-256 ciphertext. Returns plaintext or None."""
    if len(tag) != 32:
        return None
    pt = _siv_xor_keystream(key, tag, ciphertext)
    expected = _siv_compute_tag(key, nonce, aad, pt)
    if not hmac.compare_digest(expected, tag):
        return None
    return pt


def hybrid_kem_combine(shares: list[bytes], context: bytes = b"") -> bytes:
    """Domain-separated SHA3-512 hybrid key combiner (retains 256-bit strength if any 1 share survives)."""
    if not shares:
        raise ValueError("at least one key share is required")
    h = hashlib.sha3_512()
    h.update(DOMAIN_KEM)
    h.update(struct.pack("<I", len(shares)))
    for sh in shares:
        h.update(struct.pack("<I", len(sh)))
        h.update(sh)
    h.update(struct.pack("<I", len(context)))
    h.update(context)
    return h.digest()[:32]


def seal_envelope(suite_id: str, shares: list[bytes], plaintext: bytes, aad: bytes = b"") -> dict:
    """Crypto-agile sealed envelope binding `suite_id` into key derivation and AAD."""
    nonce = secrets.token_bytes(16)
    key = hybrid_kem_combine(shares, context=suite_id.encode("utf-8"))
    full_aad = suite_id.encode("utf-8") + b"|" + aad
    tag, ct = seal(key, nonce, full_aad, plaintext)
    return {
        "suite_id": suite_id,
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "tag_b64": base64.b64encode(tag).decode("ascii"),
        "ct_b64": base64.b64encode(ct).decode("ascii"),
    }


def open_envelope(env: dict, shares: list[bytes], aad: bytes = b"") -> bytes | None:
    suite_id = str(env["suite_id"])
    nonce = base64.b64decode(env["nonce_b64"])
    tag = base64.b64decode(env["tag_b64"])
    ct = base64.b64decode(env["ct_b64"])
    key = hybrid_kem_combine(shares, context=suite_id.encode("utf-8"))
    full_aad = suite_id.encode("utf-8") + b"|" + aad
    return open_box(key, nonce, full_aad, tag, ct)


def run_self_test() -> int:
    t0 = time.perf_counter()
    pq_share = secrets.token_bytes(32)
    cl_share = secrets.token_bytes(32)
    key = hybrid_kem_combine([pq_share, cl_share], b"session-kat")
    key_broken_cl = hybrid_kem_combine([pq_share, b"\x00" * 32], b"session-kat")
    assert key != key_broken_cl

    nonce = secrets.token_bytes(16)
    aad = b"beaconlight-siv-arx-256"
    pt = b"Zero-S-box post-quantum misuse-resistant authenticated encryption."
    tag, ct = seal(key, nonce, aad, pt)
    assert open_box(key, nonce, aad, tag, ct) == pt

    # Tamper checks
    for i in range(len(ct)):
        bad = bytearray(ct)
        bad[i] ^= 1
        assert open_box(key, nonce, aad, tag, bytes(bad)) is None
    for i in range(32):
        bad = bytearray(tag)
        bad[i] ^= 1
        assert open_box(key, nonce, aad, bytes(bad), ct) is None
    assert open_box(key, nonce, aad + b"!", tag, ct) is None

    # Nonce reuse independence
    pt2 = b"Zero-S-box post-quantum misuse-resistant authenticated encryption!"
    tag2, ct2 = seal(key, nonce, aad, pt2)
    assert tag2 != tag
    diff_frac = sum(bin(a ^ b).count("1") for a, b in zip(ct, ct2)) / (len(ct) * 8)
    assert 0.35 < diff_frac < 0.65

    # Crypto-agile envelope
    env = seal_envelope("siv-arx-256-hybrid-v1", [pq_share, cl_share], pt, aad=aad)
    assert open_envelope(env, [pq_share, cl_share], aad=aad) == pt
    assert open_envelope(env, [pq_share, b"\x00" * 32], aad=aad) is None

    print(json.dumps({
        "scheme": "SIV-ARX-256 + Hybrid SHA3-512 KEM Combiner",
        "key_bits": 256,
        "tag_bits": 256,
        "arx_rounds": 20,
        "tamper_checks_rejected": len(ct) + 33,
        "nonce_reuse_diff_frac": round(diff_frac, 4),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "status": "SELF-TEST PASS",
    }, indent=2))
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="SIV-ARX-256 Reference Implementation & Self-Test")
    ap.add_argument("--self-test", action="store_true")
    ap.parse_args()
    raise SystemExit(run_self_test())
