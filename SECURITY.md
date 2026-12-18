# Security Policy — SIV-ARX-256

## Audit Status
**SIV-ARX-256** is published by BeaconLight Research as an open, reproducible research and reference implementation for public cryptanalysis, formal verification, and edge-silicon evaluation.

It has **not yet undergone an independent third-party cryptographic audit**. For regulated production workloads today, pair NIST FIPS 203 (`ML-KEM`) with audited symmetric primitives (`AES-256-GCM-SIV` or `ChaCha20-Poly1305`) until independent external cryptanalysis is complete.

## Reporting Vulnerabilities or Cryptanalytic Findings
We welcome differential, linear, rotational-XOR, cube, SAT/SMT, side-channel, or implementation findings:
- Open a GitHub Security Advisory on `BeaconLight-Research/siv-arx-256`, or
- Email `dru@drewgarman.dev` with a reproducible test vector or proof-of-concept.

Confirmed breaks, reduced-round attacks, or implementation flaws will be acknowledged publicly and fixed promptly.

## Clean-Room IP Scope
This repository is a standalone open-source software reference implementation (Apache-2.0 OR MIT). Its license applies strictly to the files in this repository and grants no rights to any separate Garman Meridian LLC, iDirectShipS, or GUSystems proprietary hardware, silicon, or enterprise platform IP.
