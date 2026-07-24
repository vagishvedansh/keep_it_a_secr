#!/usr/bin/env python3
"""
keep_it_a_secret — Scan APKs for hardcoded secrets, API keys, and endpoints.
           Strip away the secrets before they strip you.

Usage:
    keep_it_a_secret target.apk
    keep_it_a_secret target.apk --check-live
    keep_it_a_secret target.apk --output json
    keep_it_a_secret target.apk --output md --check-live
"""

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from scanner import scan_directory
from reporters import print_table, print_json, print_markdown
from checker import check_live


def require_tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        print(f"[!] Required tool '{name}' not found. Install it first.")
        sys.exit(1)
    return path


def decompile(apk: Path, outdir: Path) -> None:
    jadx = require_tool("jadx")
    print(f"[*] Decompiling {apk.name} ...")
    result = subprocess.run(
        [jadx, "-d", str(outdir), "--show-bad-code", str(apk)],
        capture_output=True, text=True, timeout=600
    )
    for line in result.stderr.splitlines():
        if "ERROR" in line:
            print(f"  [!] {line.strip()}")


def main():
    parser = argparse.ArgumentParser(description="Scan APKs for hardcoded secrets.")
    parser.add_argument("apk", type=Path, nargs="?", default=None, help="Path to the APK file")
    parser.add_argument("--output", choices=["table", "json", "md"], default="table",
                        help="Output format (default: table)")
    parser.add_argument("--check-live", action="store_true",
                        help="Check if discovered keys are still active (requires Tor on port 9050)")
    parser.add_argument("--no-decompile", action="store_true",
                        help="Skip decompilation (scan existing directory)")
    parser.add_argument("--dir", type=Path, help="Existing decompiled directory (use with --no-decompile)")
    parser.add_argument("--quiet", action="store_true", help="Suppress progress output")
    args = parser.parse_args()

    if not args.no_decompile and (args.apk is None or not args.apk.exists()):
        print(f"[!] APK not found: {args.apk}")
        sys.exit(1)

    tmpdir = None
    if args.no_decompile:
        root = args.dir or Path(".")
    else:
        tmpdir = Path(tempfile.mkdtemp(prefix="kas_"))
        decompile(args.apk, tmpdir)
        root = tmpdir

    if not args.quiet:
        print("[*] Scanning for secrets ...")
    findings = scan_directory(root, quiet=args.quiet)

    if not findings:
        print("[-] No secrets found.")
        return

    if args.check_live:
        if not args.quiet:
            print("[*] Checking live status (this may take a while) ...")
        check_live(findings)

    if args.output == "json":
        print_json(findings)
    elif args.output == "md":
        print_markdown(findings, args.apk.name)
    else:
        print_table(findings)

    if tmpdir:
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()
