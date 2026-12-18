# Threat Model & Verification Contract (`siv-arx-256`)

## 1. Security Boundaries

### What `SIV-ARX-256` Protects
- **Confidentiality & integrity of symmetric payloads** (wallet backup files, encrypted descriptors, cold-storage shards, and local gateway tunnels) under 256-bit keys and deterministic nonce-misuse-resistant SIV construction.
- **Explicit non-negotiated format versioning (`suite_id`):** Envelope headers carry a static, authenticated `suite_id` so offline backups remain readable across planned algorithm transitions without runtime downgrade negotiation.
- **Constant-time ARM64 execution:** Audited ARM64 `seal` (`58` instructions) and `open` (`85` instructions) emit `0` multiply, divide, or floating-point opcodes.

### What `SIV-ARX-256` Does NOT Protect
- **Bitcoin on-chain signatures:** Symmetric AEAD cannot replace `ECDSA` or `Schnorr` on-chain signing.
- **Compromised endpoints:** If an attacker already controls the host OS or holds the plaintext symmetric key, file encryption cannot prevent exfiltration.
- **Unreviewed regulated production:** Treat as an open research primitive inviting public cryptanalysis until independent third-party audits are published.

### What `btc_quantum_guard.py` Guarantees
- **100% read-only offline execution:** Accepts public Bitcoin addresses only; zero network calls, zero telemetry, never touches private keys, seeds, or hardware-wallet signing paths.
- **Privacy-preserving refresh planning:** Outputs 1-to-1 fresh `bc1q` destination plans so users execute sweeps inside their own hardware wallet or Sparrow without merging UTXO clusters.

## 2. Reproducible Verification Contract (For Humans & Agents)

Run from the repository root as an unprivileged user (zero external network access required after toolchain install):

| Route | Command | Expected Result |
|---|---|---|
| Rust release tests | `cd rust && cargo test --release` | Exit `0`, all tests pass |
| Python + Shield + BTC Guard + IP hygiene | `python3 python/siv_arx256.py --self-test && python3 shield/beaconlight_shield.py --self-test && python3 shield/btc_quantum_guard.py --self-test && python3 shield/safe_ai_sandbox.py --self-test && python3 python/ip_hygiene_check.py` | Exit `0`, all self-tests pass |
| C99 header-only test | `cc -O2 -std=c99 -Wall -Wextra -Werror -Ic c/test_siv_arx256.c -o /tmp/test_siv_c && /tmp/test_siv_c` | Exit `0`, 0 warnings |
| JavaScript ESM test | `node js/test_siv_arx256.mjs` | Exit `0` |
| Go stdlib test | `cd go && go test -v ./...` | Exit `0` |
