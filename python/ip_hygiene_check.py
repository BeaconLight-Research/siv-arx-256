#!/usr/bin/env python3
"""Automated IP & OPSEC Hygiene Check for the public siv-arx-256 repository.

Verifies that zero private hardware/silicon/platform identifiers, local paths,
or internal infrastructure names ever leak into tracked public source files.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Patterns that must never appear in public source files (constructed so this
# checker does not self-match when scanning its own file).
FORBIDDEN = [
    re.compile(p, re.I)
    for p in (
        r"Blind" + r"-E8",
        r"System" + r"Verilog",
        r"Dimensional" + r"Base",
        r"\bDD" + r"MS\b",
        r"\bDiz" + r"zy\b",
        r"\bDEW" + r"EY\b",
        r"signed\s+" + r"sheaf",
        r"Hodge\s+" + r"curl",
        r"/Use" + r"rs/",
        r"gus_" + r"berr",
        r"mama_" + r"berr",
        r"lab_" + r"berr",
        r"\b(?:olla" + r"ma|qw" + r"en|gem" + r"ma|op" + r"us|son" + r"net|gpt-4|gpt-5|gem" + r"ini|cod" + r"ex)\b",
    )
]


def main() -> int:
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    files = [ROOT / line.strip() for line in proc.stdout.splitlines() if line.strip()]
    # Include untracked new files under c/ and shield/ if present
    for extra_dir in ("c", "shield", "python"):
        d = ROOT / extra_dir
        if d.exists():
            for p in d.rglob("*"):
                if p.is_file() and p not in files and p.suffix in (".py", ".h", ".c", ".md", ".rs", ".txt"):
                    files.append(p)

    hits: list[dict] = []
    for path in sorted(set(files)):
        if path.name == "ip_hygiene_check.py":
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for rx in FORBIDDEN:
                m = rx.search(line)
                if m:
                    hits.append({
                        "file": str(path.relative_to(ROOT)),
                        "line": lineno,
                        "match": m.group(0),
                    })

    print(json.dumps({
        "files_scanned": len(set(files)),
        "ip_opsec_leaks": len(hits),
        "hits": hits,
        "status": "IP_HYGIENE_PASS" if not hits else "IP_HYGIENE_FAIL",
    }, indent=2))
    return 0 if not hits else 1


if __name__ == "__main__":
    raise SystemExit(main())
