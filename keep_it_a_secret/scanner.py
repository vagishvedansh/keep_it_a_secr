"""
Scanner — walks decompiled source and resource trees, matching secrets via
regex patterns and heuristic rules. Returns a list of Finding dicts.
"""

import math
import re
import string
from pathlib import Path

# ---------------------------------------------------------------------------
# Patterns — ordered roughly by severity / category
# ---------------------------------------------------------------------------

PATTERNS: list[dict] = [
    # -- Supabase -----------------------------------------------------------
    {
        "name": "Supabase Secret Key",
        "severity": "CRITICAL",
        "pattern": r'sb_secret_[A-Za-z0-9_-]{20,}',
    },
    {
        "name": "Supabase Service-Role JWT",
        "severity": "CRITICAL",
        "pattern": r'eyJ[\w-]+\.eyJ[\w-]+\.(?:[\w-]+)\s*',
        "validate": lambda s: len(s) > 100 and '"role":"service_role"' in decode_jwt_payload(s),
    },
    {
        "name": "Supabase Anon JWT",
        "severity": "MEDIUM",
        "pattern": r'eyJ[\w-]+\.eyJ[\w-]+\.(?:[\w-]+)\s*',
        "validate": lambda s: '"role":"anon"' in decode_jwt_payload(s),
    },
    {
        "name": "Supabase URL",
        "severity": "INFO",
        "pattern": r'https?://[\w-]+\.supabase\.co',
    },
    # -- Firebase / Google --------------------------------------------------
    {
        "name": "Google API Key",
        "severity": "HIGH",
        "pattern": r'AIza[0-9A-Za-z_-]{35}',
    },
    {
        "name": "Firebase Project ID",
        "severity": "INFO",
        "pattern": r'(?i)(?:project_id|firebase_project)\s*[=:]\s*["\']?([a-z][a-z0-9-]{5,40})["\']?',
    },
    {
        "name": "Firebase Storage Bucket",
        "severity": "MEDIUM",
        "pattern": r'[\w-]+\.(?:firebasestorage\.app|appspot\.com)',
    },
    {
        "name": "Google OAuth Client ID",
        "severity": "LOW",
        "pattern": r'\d{12,}-[\w]+\.apps\.googleusercontent\.com',
    },
    {
        "name": "Google Gemini API Key",
        "severity": "HIGH",
        "pattern": r'AQ\.Ab[0-9A-Za-z_-]{30,}',
    },
    # -- LiveKit ------------------------------------------------------------
    {
        "name": "LiveKit URL",
        "severity": "INFO",
        "pattern": r'wss?://[\w-]+\.livekit\.cloud',
    },
    {
        "name": "LiveKit API Key",
        "severity": "CRITICAL",
        "pattern": r'LIVEKIT_API_KEY\s*[=:]\s*["\']?([A-Za-z0-9_\-=+/]+)["\']?',
    },
    {
        "name": "LiveKit API Secret",
        "severity": "CRITICAL",
        "pattern": r'LIVEKIT_API_SECRET\s*[=:]\s*["\']?([A-Za-z0-9_\-=+/]+)["\']?',
    },
    {
        "name": "LiveKit API Key (inline)",
        "severity": "MEDIUM",
        "pattern": r'API[A-Z][a-z][A-Za-z0-9]{8,20}',
    },
    # -- AWS ----------------------------------------------------------------
    {
        "name": "AWS Access Key ID",
        "severity": "CRITICAL",
        "pattern": r'AKIA[0-9A-Z]{16}',
    },
    {
        "name": "AWS Secret Access Key",
        "severity": "CRITICAL",
        "pattern": r'(?i)aws.*secret[=:]["\']?([A-Za-z0-9/+=]{40})',
    },
    # -- Generic ------------------------------------------------------------
    {
        "name": "Generic API Key",
        "severity": "HIGH",
        "pattern": r'(?i)(?:api[_-]?key|apikey|api_secret|api[_-]?token)\s*[=:]\s*["\']?([A-Za-z0-9_\-=+/]{10,})["\']?',
    },
    {
        "name": "JWT / Bearer Token",
        "severity": "HIGH",
        "pattern": r'(?i)(bearer|jwt|token)\s+([A-Za-z0-9_\-=]+\.[A-Za-z0-9_\-=]+\.[A-Za-z0-9_\-=]+)',
    },
    {
        "name": "Password / Secret Literal",
        "severity": "HIGH",
        "pattern": r'(?i)(password|secret|passwd|pwd)\s*[=:]\s*["\']?([^"\';\s]{8,})["\']?',
    },
    {
        "name": "Private SSH / TLS Key",
        "severity": "CRITICAL",
        "pattern": r'-----BEGIN\s?(?:RSA|EC|DSA|OPENSSH|PRIVATE)\s?KEY-----',
    },
    {
        "name": "Connection String",
        "severity": "HIGH",
        "pattern": r'(?i)(postgresql|mysql|mongodb|redis|amqp|rabbitmq)://[^\s"\'<>]+',
    },
    # -- URLs / Endpoints ---------------------------------------------------
    {
        "name": "API Endpoint",
        "severity": "LOW",
        "pattern": r'https?://(?:[\w-]+\.)+[\w-]+(?:/[\w./-]+)*',
    },
    {
        "name": "WebSocket URL",
        "severity": "LOW",
        "pattern": r'wss?://(?:[\w-]+\.)+[\w-]+(?:/[\w./-]+)*',
    },
    {
        "name": "IP Address (potential internal host)",
        "severity": "MEDIUM",
        "pattern": r'(?<!\d)(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?!\d)',
    },
    # -- Crypto / License ---------------------------------------------------
    {
        "name": "Base64 RSA / Private Key Blob",
        "severity": "MEDIUM",
        "pattern": r'MII[A-Za-z0-9+/=]{200,}',
    },
    {
        "name": "Base64 Encoded Blob (potential credential)",
        "severity": "LOW",
        "pattern": r'["\'][A-Za-z0-9+/=]{120,}["\']',
        "entropy_threshold": 4.8,
    },
]


def decode_jwt_payload(token: str) -> str:
    """Extract the payload segment of a JWT and decode it."""
    import base64, json
    try:
        payload_b64 = token.split(".")[1] + "=="
        decoded = base64.urlsafe_b64decode(payload_b64)
        return decoded.decode("utf-8", errors="ignore")
    except Exception:
        return ""


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    return -sum((f / length) * math.log2(f / length) for f in freq.values())


# Common false-positive Java constant names to exclude
FP_EXACT = {
    "API_UNAVAILABLE", "API_DISABLED", "API_NOT_AVAILABLE", "API_NOT_CONNECTED",
    "API_COMPATIBLE", "API_CONSOLE", "API_STATUS", "APILevel", "API_usable",
    "API_SECRET", "API_KEY_UPLOAD", "APIReady", "API_META", "API_PROPERTY",
    "API_ATTACH_META", "API_PRIORTY", "API_MESSAGE_CLASS", "API_SENT_BY_SERVER_TYPE",
    "API_RECIPIENTS_STRING", "API_FROM_REPRESENTING_N", "API_FROM_REPRESENTING_E",
    "API_MESSAGE_CLIENT_SUBM", "API_IS_FLAGGED", "API_IMPORTANCE",
    "API_DISABLED_FOR_CONNEC", "API_VERSION_UPDATE_REQU", "API_INSTALL_REQUIRED",
    "STATUS", "ERROR", "SUCCESS", "FAILED", "PENDING", "TIMEOUT", "CANCEL",
    "CONNECTED", "DISCONNECTED", "CONNECTING", "RECONNECTING",
    "ACCESS_TOKEN", "REFRESH_TOKEN", "DEVICE_TOKEN", "REGISTRATION_TOKEN",
    "UNKNOWN", "DEFAULT", "NONE", "ALL", "ANY",
}

FP_PREFIXES = {
    "ACTION_", "CATEGORY_", "EXTRA_", "INTENT_", "PERMISSION_",
    "FLAG_", "MODE_", "TYPE_", "KEY_", "VALUE_", "CONFIG_",
    "PREF_", "SETTING_", "PROPERTY_", "ATTRIBUTE_",
    "LOG_TAG", "TAG_", "DEBUG_", "RELEASE_",
}

# Domains that are documentation / namespace URLs — not app endpoints
FP_URL_DOMAINS = {
    "schemas.android.com", "www.w3.org", "schemas.openxmlformats.org",
    "purl.org", "ns.adobe.com", "developer.android.com",
    "en.wikipedia.org", "github.com", "www.apache.org",
    "www.iana.org", "tools.ietf.org", "www.rfc-editor.org",
    "docs.oasis-open.org", "msdn.microsoft.com", "www.isotc211.org",
    "www.google.com", "developers.google.com", "www.googleapis.com",
    "oauth2.googleapis.com", "firebase.google.com",
    "source.android.com", "www.loc.gov", "www.nationalarchives.gov.uk",
    "www.sljf.org", "www.slf4j.org",
}


def is_false_positive(val: str, text_lower: str) -> bool:
    if val in FP_EXACT:
        return True
    for prefix in FP_PREFIXES:
        if val.startswith(prefix):
            return True
    if "_" in val and val.isupper() and len(val) < 60:
        return True
    # env variable NAME (left side of =)
    for line in text_lower.splitlines():
        if "=" in line and line.split("=", 1)[0].strip().lower() == val.lower():
            return True
    # URL with known documentation domain
    from urllib.parse import urlparse
    if val.startswith("http"):
        try:
            domain = urlparse(val).hostname or ""
            if domain in FP_URL_DOMAINS or any(domain.endswith("." + d) for d in FP_URL_DOMAINS):
                return True
        except Exception:
            pass
    return False


def clean_match(match: str) -> str:
    """Strip surrounding quotes/whitespace."""
    return match.strip().strip("\"'").strip()


def scan_file(path: Path) -> list[dict]:
    """Scan a single file and return a list of findings."""
    findings = []
    try:
        text = path.read_text(errors="replace")
    except Exception:
        return findings

    _, ext = path.suffix.lower(), path.suffix.lower()
    if ext in (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ttf", ".otf", ".woff", ".woff2"):
        return findings

    text_lower = text.lower()

    for rule in PATTERNS:
        matches = re.findall(rule["pattern"], text)
        if not matches:
            continue

        if isinstance(matches[0], tuple):
            matches = [m[-1] for m in matches]

        for m in set(matches):
            val = clean_match(str(m))
            if len(val) < 6:
                continue

            if rule.get("entropy_threshold"):
                score = shannon_entropy(val)
                if score < rule["entropy_threshold"]:
                    continue

            if rule.get("context_needed") == "livekit":
                if "livekit" not in text_lower and "lk_" not in text_lower:
                    continue

            if rule.get("validate") and not rule["validate"](val):
                continue

            if is_false_positive(val, text_lower):
                continue

            lines = []
            for i, line in enumerate(text.splitlines(), 1):
                if val in line or val[:20] in line:
                    lines.append(i)
                    if len(lines) >= 5:
                        break

            findings.append({
                "name": rule["name"],
                "severity": rule["severity"],
                "value": val[:120] + "..." if len(val) > 120 else val,
                "file": str(path),
                "lines": lines[:5],
                "live_status": "UNKNOWN",
            })

    return findings


def scan_directory(root: Path, quiet: bool = False) -> list[dict]:
    """Recursively scan a decompiled directory for secrets."""
    all_findings = []
    ext_whitelist = {".java", ".kt", ".xml", ".json", ".yaml", ".yml", ".txt",
                     ".html", ".js", ".ts", ".cfg", ".conf", ".ini", ".env",
                     ".properties", ".gradle", ".toml", ".md", ".plist"}

    files = list(root.rglob("*"))
    total = len(files)

    for i, fpath in enumerate(files):
        if not fpath.is_file():
            continue
        if fpath.suffix.lower() not in ext_whitelist and fpath.name != ".env":
            continue

        if not quiet and total > 0 and i % 200 == 0:
            pct = int(i / total * 100)
            print(f"    [{pct:>2}%] scanned {i}/{total} files", end="\r")

        try:
            findings = scan_file(fpath)
            all_findings.extend(findings)
        except Exception:
            continue

    return all_findings
