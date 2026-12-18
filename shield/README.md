# BeaconLight Shield — One $25 Router, Whole-Room Post-Quantum Protection

> **Plain-English Guide:** [One $25 Router, Whole-Room Protection: Public Wi-Fi, Post-Quantum Security & How Safety Rubs Off](https://beaconlightresearch.org/blog/public-router-herd-shield-post-quantum-wifi.html)

When you join a public coffee-shop, airport, or hotel Wi-Fi router, four separate layers are exposed:

| Layer | What a Public Router / Attacker Can See | What Seals It |
|---|---|---|
| **1. Local Wi-Fi air & LAN** | Unencrypted packets & neighbor LAN scans | Hybrid PQ TLS (`X25519MLKEM768`) + Wi-Fi client isolation + encrypted uplink |
| **2. DNS & domain names (SNI)** | Every site you visit via plaintext UDP/53 DNS | Forced DNS-over-HTTPS (`DoH`) + Encrypted Client Hello (`ECH`) |
| **3. Harvest Now, Decrypt Later** | Recorded traffic saved for future quantum decryption | Post-quantum key exchange (`ML-KEM`) + 256-bit **SIV-ARX-256** |
| **4. Stored files, keys & frames** | Packet-size fingerprints, stolen backups, bit-flips | Fixed-bucket padded **SIV-ARX-256** frames (`256B / 1024B / 4096B`) |

## How Safety Literally "Rubs Off" (Network Herd Immunity)
1. **Router-Level Herd Shield:** Flash ONE $25 OpenWrt travel router or coffee-shop gateway with forced DoH, Wi-Fi client isolation, and an encrypted WireGuard + PQ-PSK uplink -> **every phone and laptop joining that room gets protected automatically, with zero installs on guest devices.**
2. **Metadata Crowd-Cover:** Uniform fixed-bucket frames + encrypted DNS expand the encrypted crowd, making traffic fingerprinting harder for everyone sharing the room.
3. **One-Sided Server Gravity:** Every site, CDN, or relay that enables hybrid PQC (`X25519MLKEM768`) automatically upgrades every modern client connecting to it.
4. **Zero-Dependency Open-Source Contagion:** Because `SIV-ARX-256` has zero external dependencies and zero multiply/FP instructions (`57` ARM64 seal insns), it runs on cheap routers, phones, medical monitors, and satellites where heavy crypto chokes.

## 60-Second Quickstart (Zero Dependencies)

```bash
# 1. Run uniform-framing, tamper-rejection & nonce-reuse self-test
python3 shield/beaconlight_shield.py --self-test

# 2. Audit your current Wi-Fi / router posture across all 4 layers
python3 shield/beaconlight_shield.py audit

# 3. Generate a passive OpenWrt Whole-Room Shield script (`cafe`, `family`, or `clinic`)
python3 shield/beaconlight_shield.py openwrt-gen --profile family > shield-family.sh
sh -n shield-family.sh

# 4. 60-Second Safe AI Sandbox (lock AI tools to one project folder)
python3 shield/safe_ai_sandbox.py audit
python3 shield/safe_ai_sandbox.py wrap-cmd --workspace . --cmd "ai-agent"
```

> **Cryptographic Audit Notice:** `SIV-ARX-256` and `BeaconLight Shield` are open research and reference implementations published by [BeaconLight Research](https://beaconlightresearch.org) (Apache-2.0 OR MIT). They have **not yet undergone an independent third-party cryptographic audit** and should complement — not replace — audited standards (`ML-KEM` / `WireGuard` / `TLS 1.3`) in regulated production environments.
