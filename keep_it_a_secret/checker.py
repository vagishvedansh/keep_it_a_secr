"""
Checker — optionally probes discovered APIs / keys to see if they are still
active. Uses Tor via tcurl (socks5://127.0.0.1:9050) for anonymity.
"""

import json
import re
import subprocess
import shlex
from pathlib import Path


TCURL_CMD = "curl --socks5-hostname 127.0.0.1:9050 --connect-timeout 10 --max-time 15"


def _tcurl(url: str, headers: list[str] | None = None, method: str = "GET") -> tuple[int, str]:
    """Run a curl command through Tor and return (status_code, body)."""
    cmd = shlex.split(TCURL_CMD) + ["-s", "-w", "\n%{http_code}"]
    if method == "HEAD":
        cmd += ["-I"]
    for h in (headers or []):
        cmd += ["-H", h]
    cmd += [url]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        parts = r.stdout.strip().rsplit("\n", 1)
        code = int(parts[-1]) if parts[-1].isdigit() else 0
        body = parts[0] if len(parts) > 1 else ""
        return code, body
    except Exception as exc:
        return 0, str(exc)


def _check_supabase(finding: dict) -> str:
    url_match = re.search(r'https?://([\w-]+\.supabase\.co)', finding.get("value", ""))
    if not url_match:
        return "UNKNOWN"
    base = url_match.group(0)
    val = finding["value"]

    if "sb_secret" in val or "service_role" in val:
        code, body = _tcurl(f"{base}/rest/v1/",
                            headers=["apikey: " + val, "Accept: application/json"])
        if code == 200:
            return "ACTIVE (full access)"
        elif code == 401:
            return "ACTIVE (unauthorized for this endpoint)"
        elif code == 403:
            return "RESTRICTED (blocked)"
        return f"STATUS_{code}"

    if "anon" in val or len(val) > 50:
        code, body = _tcurl(f"{base}/rest/v1/",
                            headers=["apikey: " + val, "Authorization: Bearer " + val,
                                     "Accept: application/json"])
        if code in (200, 401):
            return "ACTIVE"
        return f"STATUS_{code}"

    code, body = _tcurl(base, method="HEAD")
    if code in (200, 404):
        return "SERVER LIVE"
    return f"STATUS_{code}"


def _check_google_api(finding: dict) -> str:
    val = finding["value"]
    # Try translation API — lightweight, common
    code, body = _tcurl(
        f"https://translation.googleapis.com/language/translate/v2/languages?key={val}"
    )
    if code == 200:
        return "ACTIVE"
    if code == 403:
        if "SERVICE_DISABLED" in body:
            return "ACTIVE (key valid, API not enabled)"
        if "API_KEY_INVALID" in body or "API key not valid" in body:
            return "DEAD (invalid key)"
        if "SERVICE_NOT_AVAILABLE" in body or "not available in your location" in body:
            return "UNCLEAR (location blocked)"
        return "RESTRICTED (403)"
    if code == 400:
        return "ACTIVE (key recognized)"
    return f"STATUS_{code}"


def _check_drive(finding: dict) -> str:
    val = finding["value"]
    code, body = _tcurl(
        f"https://www.googleapis.com/drive/v3/files?key={val}&pageSize=1"
    )
    if code == 200:
        return "ACTIVE (files accessible)"
    if code == 403:
        if "insufficientFilePermissions" in body:
            return "ACTIVE (key valid, no Drive access)"
        return "RESTRICTED (403)"
    if code == 401:
        return "UNCLEAR (auth required)"
    return f"STATUS_{code}"


def _check_livekit(finding: dict) -> str:
    url_match = re.search(r'wss?://([\w-]+\.livekit\.cloud)', finding.get("value", ""))
    if url_match:
        base = f"https://{url_match.group(1)}"
        code, _ = _tcurl(base, method="HEAD")
        if code == 200:
            return "SERVER LIVE"
        return f"STATUS_{code}"
    return "UNKNOWN (not a URL)"


def _check_endpoint(finding: dict) -> str:
    url_match = re.search(r'(https?://[^\s"\'<>]+)', finding.get("value", ""))
    if url_match:
        url = url_match.group(1).rstrip("/.,;")
        code, _ = _tcurl(url, method="HEAD")
        if code in (200, 301, 302, 403, 401):
            return f"SERVER RESPONDS ({code})"
        return f"STATUS_{code}"
    return "UNKNOWN"


ROUTINES: dict[str, callable] = {
    "Supabase": _check_supabase,
    "Google API Key": _check_google_api,
    "Google Gemini API Key": _check_google_api,
    "Drive": _check_drive,
    "LiveKit": _check_livekit,
    "API Endpoint": _check_endpoint,
    "WebSocket URL": _check_endpoint,
}


def check_live(findings: list[dict]) -> None:
    """Check each finding's live status and update it in-place."""
    # Deduplicate by value
    seen = {}
    for f in findings:
        v = f["value"]
        if v not in seen:
            seen[v] = f

    for i, f in enumerate(findings):
        name = f["name"]
        routine = None
        for key, fn in ROUTINES.items():
            if key in name:
                routine = fn
                break

        if routine:
            print(f"  [{i+1}/{len(findings)}] {f['name']} ... ", end="", flush=True)
            status = routine(f)
            print(status)
            f["live_status"] = status
        else:
            f["live_status"] = "N/A"
