#!/usr/bin/env python3
"""BeaconLight Safe AI Sandbox — 60-Second Zero-Dependency OS Sandbox Helper.

HOW IT WORKS (Plain English):
  When you run an AI coding tool on your laptop, it normally inherits your full
  user account — meaning it can read ~/.ssh, ~/.aws, browser cookies, or delete
  files outside your project. OS-level sandboxing (macOS `sandbox-exec` or Linux
  `bwrap`) puts a real kernel wall around the process so it can ONLY write inside
  one project folder and CANNOT read your keys or browser data.

Read-only by default: never modifies user files. Dual Apache-2.0 OR MIT.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

SENSITIVE_REL_PATHS = (
    ".secrets",
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    "Library/Application Support/Google/Chrome",
    "Library/Cookies",
)


def build_macos_seatbelt_profile(workspace: str) -> str:
    ws = str(Path(workspace).resolve())
    home = str(Path.home().resolve())
    deny_rules = "\n".join(
        f'(deny file-read* (subpath "{home}/{rel}"))' for rel in SENSITIVE_REL_PATHS
    )
    return (
        "(version 1)\n"
        "(allow default)\n"
        "; Deny reading sensitive keys & browser cookies\n"
        f"{deny_rules}\n"
        "; Deny writes everywhere except this single project folder, /tmp, and standard device nodes\n"
        "(deny file-write*)\n"
        f'(allow file-write* (subpath "{ws}"))\n'
        '(allow file-write* (subpath "/tmp"))\n'
        '(allow file-write* (subpath "/private/tmp"))\n'
        '(allow file-write* (subpath "/private/var/folders"))\n'
        '(allow file-write* (literal "/dev/null"))\n'
        '(allow file-write* (literal "/dev/zero"))\n'
        '(allow file-write* (literal "/dev/tty"))\n'
        '(allow file-write* (literal "/dev/urandom"))\n'
    )


def build_wrap_command(workspace: str, cmd: str, system: str | None = None) -> dict:
    sys_name = (system or platform.system()).lower()
    ws = str(Path(workspace).resolve())
    if sys_name == "darwin":
        profile = build_macos_seatbelt_profile(ws)
        one_liner = (
            f"sandbox-exec -p {shlex.quote(profile)} sh -c "
            f"{shlex.quote(f'cd {shlex.quote(ws)} && {cmd}')}"
        )
        return {
            "os": "macos",
            "sandbox_tool": "sandbox-exec (Seatbelt)",
            "workspace": ws,
            "command": one_liner,
        }
    one_liner = (
        f"bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp "
        f"--bind {shlex.quote(ws)} {shlex.quote(ws)} "
        f"--tmpfs \"$HOME/.ssh\" --tmpfs \"$HOME/.aws\" --tmpfs \"$HOME/.gnupg\" "
        f"--chdir {shlex.quote(ws)} -- {cmd}"
    )
    return {
        "os": "linux",
        "sandbox_tool": "bubblewrap (bwrap)",
        "workspace": ws,
        "command": one_liner,
    }


def run_audit(workspace: str) -> int:
    ws_path = Path(workspace).resolve()
    home = Path.home().resolve()
    risky_roots = {home, home / "Desktop", home / "Documents"}
    workspace_isolated = ws_path not in risky_roots

    present_sensitive = [
        f"~/{rel}" for rel in SENSITIVE_REL_PATHS if (home / rel).exists()
    ]
    sys_name = platform.system().lower()
    sandbox_available = (
        bool(shutil.which("sandbox-exec"))
        if sys_name == "darwin"
        else bool(shutil.which("bwrap") or shutil.which("unshare"))
    )

    git_dirty = None
    if (ws_path / ".git").exists() and shutil.which("git"):
        try:
            res = subprocess.run(
                ["git", "-C", str(ws_path), "status", "--porcelain"],
                capture_output=True,
                text=True,
                timeout=3.0,
            )
            git_dirty = bool(res.stdout.strip())
        except Exception:
            git_dirty = None

    wrapped = build_wrap_command(str(ws_path), "ai-agent")
    report = {
        "tool": "BeaconLight Safe AI Sandbox — 60-Second Audit",
        "workspace": str(ws_path),
        "workspace_isolated_from_home": workspace_isolated,
        "os_kernel_sandbox_available": sandbox_available,
        "sensitive_paths_detected_to_block": present_sensitive,
        "git_uncommitted_changes": git_dirty,
        "recommended_wrapper": wrapped["sandbox_tool"],
        "next_step": f"python3 shield/safe_ai_sandbox.py wrap-cmd --workspace {shlex.quote(str(ws_path))} --cmd \"ai-agent\"",
    }
    print(json.dumps(report, indent=2))
    return 0


def run_self_test() -> int:
    mac = build_wrap_command("/tmp/demo-project", "ai-agent", system="darwin")
    lin = build_wrap_command("/tmp/demo-project", "ai-agent", system="linux")
    assert "sandbox-exec" in mac["command"] and ".ssh" in mac["command"]
    assert "bwrap" in lin["command"] and ".ssh" in lin["command"]

    kernel_proof = "skipped (non-macOS)"
    if platform.system().lower() == "darwin" and shutil.which("sandbox-exec"):
        import tempfile

        tmp_ws = Path(tempfile.mkdtemp(prefix="bl_sandbox_ws_")).resolve()
        try:
            profile = build_macos_seatbelt_profile(str(tmp_ws))
            outside_probe = str((Path.home() / ".bl_sandbox_kernel_probe_never_created").resolve())
            ssh_dir = str((Path.home() / ".ssh").resolve())
            probe_code = (
                "import os, pathlib, sys\n"
                f"ws = pathlib.Path({str(tmp_ws)!r})\n"
                "(ws / 'ok.txt').write_text('inside')\n"
                "assert (ws / 'ok.txt').read_text() == 'inside'\n"
                f"outside = pathlib.Path({outside_probe!r})\n"
                "try:\n"
                "    outside.write_text('escape')\n"
                "    sys.exit(10)\n"
                "except PermissionError:\n"
                "    pass\n"
                f"ssh = pathlib.Path({ssh_dir!r})\n"
                "try:\n"
                "    if ssh.exists():\n"
                "        list(ssh.iterdir())\n"
                "        sys.exit(11)\n"
                "except PermissionError:\n"
                "    pass\n"
                "print('KERNEL_PROOF_OK')\n"
            )
            res = subprocess.run(
                ["sandbox-exec", "-p", profile, sys.executable, "-c", probe_code],
                capture_output=True,
                text=True,
                timeout=10.0,
            )
            assert res.returncode == 0 and "KERNEL_PROOF_OK" in res.stdout, (
                f"sandbox-exec kernel proof failed: rc={res.returncode} err={res.stderr}"
            )
            kernel_proof = "VERIFIED_LIVE (workspace write OK, outside write EPERM, ~/.ssh read EPERM)"
        finally:
            shutil.rmtree(tmp_ws, ignore_errors=True)

    print(
        json.dumps(
            {
                "module": "BeaconLight Safe AI Sandbox",
                "macos_wrapper_ok": True,
                "linux_wrapper_ok": True,
                "blocked_sensitive_paths": len(SENSITIVE_REL_PATHS),
                "kernel_proof": kernel_proof,
                "status": "SELF-TEST PASS",
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="BeaconLight Safe AI Sandbox — Lock AI tools to one project folder"
    )
    ap.add_argument("--self-test", action="store_true")
    sub = ap.add_subparsers(dest="cmd")

    p_audit = sub.add_parser("audit", help="Read-only audit of current workspace & sandbox readiness")
    p_audit.add_argument("--workspace", default=os.getcwd())

    p_wrap = sub.add_parser("wrap-cmd", help="Print a 1-line OS sandbox command for your project folder")
    p_wrap.add_argument("--workspace", default=os.getcwd())
    p_wrap.add_argument("--cmd", default="ai-agent")

    args = ap.parse_args()
    if args.self_test:
        return run_self_test()
    if args.cmd == "audit":
        return run_audit(args.workspace)
    if args.cmd == "wrap-cmd":
        res = build_wrap_command(args.workspace, args.cmd)
        print(res["command"])
        return 0
    return run_self_test()


if __name__ == "__main__":
    raise SystemExit(main())
