# Security Policy

## Scope & Honest Production Status

`SIV-ARX-256` (The BeaconLight Lock) is an open-source, zero-dependency symmetric AEAD research library with byte-for-byte parity across Rust, Python, C99, Go, and JavaScript.

- **Independent Cryptanalysis Status:** `SIV-ARX-256` has **not** yet completed an independent third-party cryptographic audit for regulated production use. Do not deploy it as a sole control in regulated environments without external review.
- **Role in a Post-Quantum Stack:** `SIV-ARX-256` provides **symmetric authenticated encryption** for files, backups, shards, and gateway tunnels. It does **not** replace asymmetric key exchange or digital signatures (including Bitcoin's on-chain `ECDSA` / `Schnorr` signatures). Pair it with audited NIST `ML-KEM` and `ML-DSA` for handshakes and signing.
- **`btc_quantum_guard.py` Boundary:** Read-only offline exposure scanner (`BIP 362` heuristic). Accepts **public addresses only** — never seeds, private keys, `xprv`, or signing operations.

## Reporting a Vulnerability

Please report cryptographic breaks, side-channel findings, test-vector discrepancies, or implementation bugs via GitHub Security Advisories on this repository or to `security@beaconlightresearch.org`.

Include:
1. Affected implementation (`rust/`, `python/`, `c/`, `go/`, `js/`, or `shield/`).
2. Minimal reproducible input or proof-of-concept.
3. Expected vs. observed behavior.

We welcome public cryptanalysis and will credit verified disclosures.
