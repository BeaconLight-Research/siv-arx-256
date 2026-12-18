#!/usr/bin/env python3
"""BeaconLight BTC Quantum Guard — Zero-Dependency Read-Only Exposure Scanner & Key-Refresh Planner.

100% offline / read-only: NEVER asks for, reads, or touches private keys or seed phrases.
Uses BIP-362 key-level exposure rules to flag quantum-exposed Bitcoin addresses & UTXOs,
plans privacy-preserving key-refresh sweeps (strictly 1 destination per source address, never
merging distinct address clusters), and seals watch-only descriptors / backups inside
hot-swappable `suite_id`-bound envelopes (default: `siv-arx-256-v1`).

Security Notice:
  - Symmetric encryption (`SIV-ARX-256`) protects backups, descriptors, and transport channels;
    it does NOT replace Bitcoin's on-chain ECDSA/Schnorr signature scheme.
  - Stopping address reuse + sweeping exposed UTXOs into fresh never-spent hash-locked outputs
    eliminates most active quantum exposure today without requiring a Bitcoin soft fork.
  - SIV-ARX-256 has not yet undergone an independent third-party cryptographic audit; `suite_id`
    envelope binding lets teams hot-swap to audited NIST primitives (e.g., AES-256-GCM-SIV + ML-KEM)
    without breaking backup containers.
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))

from siv_arx256 import open_box, seal  # noqa: E402

BACKUP_MAGIC = b"BLBTCENV1"
HEX_PUBKEY_RE = re.compile(r"^(?:04[0-9a-fA-F]{128}|0[23][0-9a-fA-F]{64})$")
BECH32M_TR_RE = re.compile(r"^(?:bc1p|tb1p|bcrt1p)[02-9ac-hj-np-z]{58}$", re.IGNORECASE)
BECH32_V0_P2WPKH_RE = re.compile(r"^(?:bc1q|tb1q|bcrt1q)[02-9ac-hj-np-z]{38}$", re.IGNORECASE)
BECH32_V0_P2WSH_RE = re.compile(r"^(?:bc1q|tb1q|bcrt1q)[02-9ac-hj-np-z]{58}$", re.IGNORECASE)
BASE58_P2PKH_RE = re.compile(r"^[1mn][1-9A-HJ-NP-Za-km-z]{25,34}$")
BASE58_P2SH_RE = re.compile(r"^[32][1-9A-HJ-NP-Za-km-z]{25,34}$")


def classify_address(address: str, spend_count: int = 0) -> dict:
    """Classify a Bitcoin address or raw P2PK pubkey under BIP-362 quantum exposure rules."""
    addr = address.strip()
    if spend_count < 0:
        raise ValueError("spend_count must be >= 0")

    if HEX_PUBKEY_RE.match(addr):
        return {
            "address": addr,
            "script_type": "P2PK",
            "spend_count": spend_count,
            "risk": "CRITICAL",
            "pubkey_exposed": True,
            "action": "SWEEP_NOW",
            "reason": "Raw secp256k1 public key is permanently exposed on-chain in scriptPubKey.",
        }

    if BECH32M_TR_RE.match(addr):
        return {
            "address": addr,
            "script_type": "P2TR",
            "spend_count": spend_count,
            "risk": "HIGH",
            "pubkey_exposed": True,
            "action": "PLAN_REFRESH",
            "reason": "Taproot key-path exposes a tweaked x-only secp256k1 public key on-chain; prefer fresh hash-locked bc1q for cold storage until PQ witness support exists.",
        }

    script_type = None
    if BECH32_V0_P2WPKH_RE.match(addr):
        script_type = "P2WPKH"
    elif BECH32_V0_P2WSH_RE.match(addr):
        script_type = "P2WSH"
    elif BASE58_P2PKH_RE.match(addr):
        script_type = "P2PKH"
    elif BASE58_P2SH_RE.match(addr):
        script_type = "P2SH"

    if script_type is None:
        return {
            "address": addr,
            "script_type": "UNKNOWN",
            "spend_count": spend_count,
            "risk": "UNKNOWN",
            "pubkey_exposed": False,
            "action": "INSPECT",
            "reason": "Unrecognized Bitcoin address or script format.",
        }

    if spend_count > 0:
        return {
            "address": addr,
            "script_type": script_type,
            "spend_count": spend_count,
            "risk": "CRITICAL",
            "pubkey_exposed": True,
            "action": "SWEEP_NOW",
            "reason": f"Reused {script_type} address ({spend_count} prior spend(s)) — public key is already revealed on-chain.",
        }

    return {
        "address": addr,
        "script_type": script_type,
        "spend_count": 0,
        "risk": "PROTECTED_TODAY",
        "pubkey_exposed": False,
        "action": "HOLD",
        "reason": f"Fresh unspent {script_type} output — public key remains hidden behind a cryptographic hash until first spend.",
    }


def plan_key_refresh(utxos: list[dict], fresh_addresses: list[str]) -> dict:
    """Build a privacy-preserving unsigned-PSBT key-refresh plan.

    Rules:
      - Only sweeps CRITICAL and HIGH exposure UTXOs.
      - Strictly groups by source address (NEVER merges distinct addresses into one tx,
        preventing common-input-ownership privacy doxxing).
      - Requires fresh, never-spent hash-locked destination addresses (PROTECTED_TODAY).
    """
    valid_dests = []
    for dest in fresh_addresses:
        c = classify_address(dest, spend_count=0)
        if c["risk"] != "PROTECTED_TODAY":
            raise ValueError(f"Fresh destination {dest!r} is not PROTECTED_TODAY ({c['script_type']} / {c['risk']})")
        valid_dests.append(dest.strip())

    groups: dict[str, dict] = {}
    safe_sats = 0
    exposed_sats = 0

    for u in utxos:
        c = classify_address(u["address"], spend_count=int(u.get("spend_count", 0)))
        sats = int(u["sats"])
        if c["risk"] in ("CRITICAL", "HIGH"):
            exposed_sats += sats
            g = groups.setdefault(
                c["address"],
                {
                    "source_address": c["address"],
                    "script_type": c["script_type"],
                    "risk": c["risk"],
                    "reason": c["reason"],
                    "inputs": [],
                    "total_sats": 0,
                },
            )
            g["inputs"].append({"txid": u["txid"], "vout": int(u["vout"]), "sats": sats})
            g["total_sats"] += sats
        else:
            safe_sats += sats

    if len(valid_dests) < len(groups):
        raise ValueError(
            f"Need at least {len(groups)} fresh unused bc1q destinations (1 per exposed source address) to avoid merging clusters; got {len(valid_dests)}."
        )

    sweeps = []
    for idx, group in enumerate(groups.values()):
        dest = valid_dests[idx]
        sweeps.append(
            {
                "sweep_index": idx + 1,
                "source_address": group["source_address"],
                "script_type": group["script_type"],
                "risk": group["risk"],
                "destination_address": dest,
                "inputs": group["inputs"],
                "total_sats": group["total_sats"],
                "privacy_guarantee": "SINGLE_SOURCE_ADDRESS_ONLY_NO_CLUSTER_MERGE",
                "signing_hint": "Build unsigned PSBT in Sparrow / Coldcard / Bitcoin Core walletcreatefundedpsbt; sign offline.",
            }
        )

    return {
        "schema": "beaconlight.btc_quantum_guard.v1",
        "read_only": True,
        "private_keys_touched": False,
        "exposed_source_addresses": len(groups),
        "exposed_sats": exposed_sats,
        "protected_today_sats": safe_sats,
        "sweeps": sweeps,
    }


def seal_backup(
    key: bytes,
    payload: dict,
    suite_id: str = "siv-arx-256-v1",
    nonce: bytes | None = None,
) -> dict:
    """Seal a watch-only descriptor or sweep plan in a hot-swappable `suite_id`-bound envelope."""
    if suite_id != "siv-arx-256-v1":
        raise ValueError(f"Unsupported suite_id in stdlib reference: {suite_id!r}")
    use_nonce = nonce if nonce is not None else secrets.token_bytes(16)
    aad = BACKUP_MAGIC + b"|" + suite_id.encode("utf-8")
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    tag, ct = seal(key, use_nonce, aad, raw)
    return {
        "format": BACKUP_MAGIC.decode("ascii"),
        "suite_id": suite_id,
        "nonce_b64": base64.b64encode(use_nonce).decode("ascii"),
        "tag_b64": base64.b64encode(tag).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
    }


def open_backup(key: bytes, envelope: dict) -> dict | None:
    """Verify and decrypt a `suite_id`-bound backup envelope. Returns None on any tamper or suite mismatch."""
    if envelope.get("format") != BACKUP_MAGIC.decode("ascii"):
        return None
    suite_id = envelope.get("suite_id")
    if suite_id != "siv-arx-256-v1":
        return None
    try:
        nonce = base64.b64decode(envelope["nonce_b64"])
        tag = base64.b64decode(envelope["tag_b64"])
        ct = base64.b64decode(envelope["ciphertext_b64"])
    except Exception:
        return None
    aad = BACKUP_MAGIC + b"|" + suite_id.encode("utf-8")
    pt = open_box(key, nonce, aad, tag, ct)
    if pt is None:
        return None
    return json.loads(pt.decode("utf-8"))


def run_self_test() -> int:
    # 1. Address classification tests
    p2pk = "04" + ("ab" * 64)
    p2tr = "bc1p" + ("q" * 58)
    p2wpkh_fresh = "bc1q" + ("a" * 38)
    p2wpkh_reused = "bc1q" + ("c" * 38)
    p2pkh_reused = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"

    assert classify_address(p2pk)["risk"] == "CRITICAL"
    assert classify_address(p2tr)["risk"] == "HIGH"
    assert classify_address(p2wpkh_fresh, spend_count=0)["risk"] == "PROTECTED_TODAY"
    assert classify_address(p2wpkh_reused, spend_count=2)["risk"] == "CRITICAL"
    assert classify_address(p2pkh_reused, spend_count=1)["risk"] == "CRITICAL"

    # 2. Privacy-preserving key-refresh sweep plan (no cluster merging)
    utxos = [
        {"txid": "aa" * 32, "vout": 0, "address": p2wpkh_reused, "sats": 150_000, "spend_count": 3},
        {"txid": "bb" * 32, "vout": 1, "address": p2wpkh_reused, "sats": 50_000, "spend_count": 3},
        {"txid": "cc" * 32, "vout": 0, "address": p2tr, "sats": 300_000, "spend_count": 0},
        {"txid": "dd" * 32, "vout": 0, "address": p2wpkh_fresh, "sats": 500_000, "spend_count": 0},
    ]
    fresh_dests = ["bc1q" + ("d" * 38), "bc1q" + ("e" * 38)]
    plan = plan_key_refresh(utxos, fresh_dests)
    assert plan["private_keys_touched"] is False
    assert plan["exposed_source_addresses"] == 2
    assert plan["exposed_sats"] == 500_000
    assert plan["protected_today_sats"] == 500_000
    assert len(plan["sweeps"]) == 2
    assert plan["sweeps"][0]["destination_address"] != plan["sweeps"][1]["destination_address"]

    # 3. Hot-swappable suite_id backup envelope + 1-bit tamper + suite tamper rejection
    key = bytes([0x37]) * 32
    env = seal_backup(key, plan, suite_id="siv-arx-256-v1")
    opened = open_backup(key, env)
    assert opened == plan

    # Tamper 1 bit of ciphertext
    bad_ct = bytearray(base64.b64decode(env["ciphertext_b64"]))
    bad_ct[0] ^= 0x01
    bad_env = dict(env, ciphertext_b64=base64.b64encode(bytes(bad_ct)).decode("ascii"))
    assert open_backup(key, bad_env) is None

    # Tamper suite_id
    wrong_suite = dict(env, suite_id="aes-256-gcm-siv-v1")
    assert open_backup(key, wrong_suite) is None

    print("BTC_QUANTUM_GUARD_SELF_TEST: PASS (5/5 address classes, non-merging sweep plan, suite_id tamper rejection)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only Bitcoin BIP-362 quantum exposure scanner & key-refresh planner.")
    ap.add_argument("--self-test", action="store_true", help="Run built-in verification suite.")
    ap.add_argument("--check", metavar="ADDRESS", help="Classify a single Bitcoin address or raw P2PK pubkey.")
    ap.add_argument("--spends", type=int, default=0, help="Prior spend count for --check (default 0).")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()
    if args.check:
        print(json.dumps(classify_address(args.check, spend_count=args.spends), indent=2))
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
