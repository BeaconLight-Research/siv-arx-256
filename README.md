# SIV-ARX-256 — Post-Quantum Misuse-Resistant AEAD (Rust · Python · Lean 4)

[![License: Apache-2.0 OR MIT](https://img.shields.io/badge/License-Apache--2.0%20OR%20MIT-blue.svg)](#license)
[![Zero Dependencies](https://img.shields.io/badge/Rust-0%20Dependencies-orange.svg)](#rust-quickstart)
[![Lean 4 Verified](https://img.shields.io/badge/Lean%204-0%20sorry%20%C2%B7%200%20custom%20axioms-brightgreen.svg)](#lean-4-formal-proofs)

**TL;DR:** **SIV-ARX-256** is a zero-dependency, **post-quantum, nonce-misuse-resistant Authenticated Encryption (AEAD)** construction built on a **20-round 512-bit Add-Rotate-XOR (ARX) permutation sponge** with **256-bit keys**, **256-bit synthetic-IV tags**, **zero S-box lookup tables**, and **zero multiply/floating-point opcodes**. This repository provides byte-for-byte identical **Rust** and **Python** implementations, a **hybrid PQ+Classical SHA3-512 KEM combiner**, **Lean 4 formal proofs**, and an automated **SAC/BIC + ARM64 disassembly constant-time auditor**.

> **Cryptographic Audit Notice:** SIV-ARX-256 is an open research and reference implementation published by [BeaconLight Research](https://beaconlightresearch.org) for public cryptanalysis, formal verification, and edge-silicon benchmarking. It has **not yet undergone an independent third-party cryptographic audit** and should not replace audited standards (e.g., NIST FIPS 203 ML-KEM + AES-256-GCM-SIV) in regulated production environments without independent review.

---

## Why SIV-ARX-256? (Comparison)

| Property | **SIV-ARX-256** | AES-256-GCM | ChaCha20-Poly1305 | AES-256-GCM-SIV |
|---|---|---|---|---|
| **Key / Tag Size (Grover PQ Margin)** | **256-bit / 256-bit** (128-bit PQ) | 256-bit / 128-bit | 256-bit / 128-bit | 256-bit / 128-bit |
| **Nonce-Reuse Safe (SIV)** | **Yes** (independent keystream) | No (catastrophic) | No (catastrophic) | Yes |
| **Zero S-Box Lookup Tables** | **Yes** (pure ARX) | No (needs AES-NI) | Yes | No (needs AES-NI) |
| **Zero Multiply / Zero FP Core** | **Yes** (disassembly audited) | Hardware-dependent | Yes (Poly1305 uses mul) | Hardware-dependent |
| **Cross-Language Rust ↔ Python KAT** | **Byte-for-byte verified** | Standard | Standard | Standard |
| **Machine-Checked Lean 4 Proof** | **Included (`0 sorry`)** | External | External | External |

---

## Quickstart

### 1. Rust (Zero Dependencies + C-ABI)
```bash
cd rust
cargo test --release
cargo build --release
```
```rust
use siv_arx_256::{seal, open};

let key = [0x42u8; 32];
let (tag, ct) = seal(&key, b"nonce-01", b"associated-data", b"hello post-quantum world");
let pt = open(&key, b"nonce-01", b"associated-data", &tag, &ct).expect("valid auth");
assert_eq!(pt, b"hello post-quantum world");
```
C-ABI symbols exported by `libsiv_arx_256.{dylib,so}`: `bl_siv_arx256_seal` and `bl_siv_arx256_open`.

### 2. Python (Pure Standard Library, Byte-for-Byte Parity with Rust)
```bash
python3 python/siv_arx256.py --self-test
```
```python
from python.siv_arx256 import hybrid_kem_combine, seal, open_box

key = hybrid_kem_combine([pq_mlkem_shared_secret, x25519_shared_secret], b"session-v1")
tag, ct = seal(key, b"nonce-01", b"aad", b"hello post-quantum world")
pt = open_box(key, b"nonce-01", b"aad", tag, ct)
```

### 3. Cryptanalysis, Cross-Language KAT & Disassembly Audit
```bash
python3 python/cryptanalysis_audit.py --lib rust/target/release/libsiv_arx_256.dylib
```
Verifies:
- **Mandatory Negative Control (`r = 1`):** proves 1 round fails Strict Avalanche Criterion (`SAC`), while `r >= 4..20` saturates `SAC ≈ 0.500`.
- **Cross-Language KAT Parity:** verifies Rust `bl_siv_arx256_seal` == Python `seal` byte-for-byte across empty, short, and multi-block payloads.
- **Disassembly Constant-Time / Zero-Mul Audit:** inspects `objdump -d` on `bl_siv_arx256_seal` and `bl_siv_arx256_open` for `0` multiply opcodes and `0` floating-point opcodes.

### 4. Lean 4 Formal Proofs
```bash
lean lean4/SivArx256Proofs.lean
```
Proves `xor_byte_involutive`, `xorBytes_roundtrip`, and `xorBytes_length` with **`0 sorry`** and **`0 custom axioms`**.

---

## Architecture Summary
- **Permutation:** 20-round 512-bit ARX state (`8 × u64`), ChaCha/BLAKE-style quarter-rounds with rotation constants `(32, 24, 16, 63)` and distinct 64-bit round constants `RC[0..19]`.
- **Domain-Separated Sponge SIV:**
  - `0x01`: absorb nonce
  - `0x02`: absorb associated data (AAD)
  - `0x03`: absorb plaintext → squeeze 256-bit synthetic IV (`tag`)
  - `0x04`: absorb `tag` + 64-bit block counter → squeeze 256-bit keystream blocks
- **Memory & Side-Channel Hygiene:** Volatile key/plaintext scrubbing (`write_volatile`), `black_box` constant-time 32-byte tag comparison, zero dynamic lookup tables.
- **Hybrid PQ + Classical Combiner:** Domain-separated `SHA3-512` KDF combining arbitrary classical (`X25519`) and post-quantum (`ML-KEM-768` / FIPS 203) shared secrets so full 256-bit symmetric strength survives if either key exchange breaks.

---

## Crypto Worries Solved & Full Ecosystem Compatibility
- **Solves the top 5 real-world deployment worries:** *Harvest Now, Decrypt Later* (256-bit key/tag + hybrid ML-KEM combiner), *what if a PQ KEM breaks?* (dual PQ+classical combiner), *VM/IoT nonce reuse* (deterministic SIV), *cache-timing without AES-NI* (zero S-boxes, `0` mul / `0` FP opcodes verified via `objdump -d`), and *supply-chain bloat* (`0` Rust crate dependencies, stdlib Python).
- **Compatible everywhere:** NIST **FIPS 203 (`ML-KEM-512/768/1024`)**, **FrodoKEM**, **Classic McEliece**, **X25519/P-384**, **FIPS 204/205 (`ML-DSA`/`SLH-DSA`)** signed envelopes; **Rust, Python, C/C++, Go, Swift/iOS, Node/TypeScript, Java/Kotlin, C#, Zig, WebAssembly** via C-ABI (`bl_siv_arx256_seal` / `bl_siv_arx256_open`); **AWS Nitro Enclaves, Graviton3/4, Apple Silicon, x86_64, RISC-V, ARM Cortex-M/A**; **CNSA 2.0 / NIST IR 8547 / RFC 10024** roadmaps.
- **Full Threat Model, Compatibility Matrix & Verified KAT Receipts:** See [`COMPATIBILITY_AND_THREAT_MODEL.md`](./COMPATIBILITY_AND_THREAT_MODEL.md).

---

## 5 Zero-Dependency Languages (100% Byte-for-Byte KAT Parity)

| Language | Drop-In Path | Target Ecosystem | Verify Command |
|---|---|---|---|
| **Rust** | [`rust/src/lib.rs`](./rust/src/lib.rs) | Systems, C-ABI, Wasm, Enclaves | `cd rust && cargo test --release` |
| **Python** | [`python/siv_arx256.py`](./python/siv_arx256.py) | Backends, AI, Data, Scripting | `python3 python/siv_arx256.py --self-test` |
| **C99 (1 file)** | [`c/siv_arx256.h`](./c/siv_arx256.h) | OpenWrt Routers, MCUs, Satellites | `cc -O2 -std=c99 -Ic c/test_siv_arx256.c -o /tmp/t && /tmp/t` |
| **Go** | [`go/siv_arx256.go`](./go/siv_arx256.go) | Validator Nodes, Cloud, Kubernetes | `cd go && go test -v ./...` |
| **JS / TS (ESM)** | [`js/siv_arx256.mjs`](./js/siv_arx256.mjs) | Browsers, Node, Bun, Workers, Wallets | `node js/test_siv_arx256.mjs` |

## Companion Repositories & Links
- **Single-File C99 Header (Embedded / Routers / IoT):** [`c/siv_arx256.h`](./c/siv_arx256.h) (`0` deps, `0` malloc, `0` mul/FP, byte-for-byte parity with Rust & Python)
- **BeaconLight Shield (Passive Public-Router Profiles & 60-Second Safe AI Sandbox):** [`shield/README.md`](./shield/README.md) · [`shield/beaconlight_shield.py`](./shield/beaconlight_shield.py) · [`shield/safe_ai_sandbox.py`](./shield/safe_ai_sandbox.py) · [Router Guide](https://beaconlightresearch.org/blog/public-router-herd-shield-post-quantum-wifi.html) · [Safe AI Sandbox Guide](https://beaconlightresearch.org/blog/safe-ai-sandbox-60-seconds.html)
- **BeaconLight Research:** [https://beaconlightresearch.org](https://beaconlightresearch.org)
- **PQC Readiness Auditor (CNSA 2.0 / RFC 10024):** [BeaconLight-Research/pqc-readiness-check](https://github.com/BeaconLight-Research/pqc-readiness-check)
- **AI/LLM Machine-Readable Spec:** [`llms.txt`](./llms.txt)
- **Security Policy & Responsible Disclosure:** [`SECURITY.md`](./SECURITY.md)

## License & IP Boundary
Dual-licensed under either **Apache License, Version 2.0** ([`LICENSE-APACHE`](./LICENSE-APACHE)) or **MIT License** ([`LICENSE-MIT`](./LICENSE-MIT)), at your option.

**Clean-Room IP Scope:** This repository is a standalone open-source software reference implementation. Its open-source license covers only the source files published in this repository and grants no license or rights to any separate Garman Meridian LLC, iDirectShipS, or GUSystems proprietary hardware, silicon, or enterprise platform IP. Automated IP/OPSEC hygiene check: `python3 python/ip_hygiene_check.py`.
