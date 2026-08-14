#!/usr/bin/env python3
"""
cookie_analyzer.py — Cookie detector and decoder for CTF / authorized pentesting
Usage: python3 cookie_analyzer.py
       python3 cookie_analyzer.py -c "<cookie_value>"
"""

import sys
import base64
import json
import re
import binascii
import hashlib
import struct
import zlib
import argparse
from urllib.parse import unquote
from datetime import datetime

RESET = "\033[0m"
BOLD = "\033[1m"
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
DIM = "\033[2m"


def banner():
    print(f"""
{CYAN}{BOLD}╔══════════════════════════════════════════════╗
║       Cookie Analyzer — CTF / Pentest        ║
╚══════════════════════════════════════════════╝{RESET}
""")


def b64_decode_safe(s: str) -> bytes | None:
    """Try to decode standard and URL-safe Base64 with automatic padding."""
    for variant in [s, s.replace("-", "+").replace("_", "/")]:
        padded = variant + "=" * (-len(variant) % 4)
        for enc in ["utf-8", "latin-1"]:
            try:
                return base64.b64decode(padded)
            except Exception:
                continue
    return None


def try_json(data: bytes) -> dict | None:
    for enc in ["utf-8", "latin-1"]:
        try:
            return json.loads(data.decode(enc))
        except Exception:
            continue
    return None


def fmt_ts(ts):
    try:
        return datetime.utcfromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return str(ts)


def print_section(title: str):
    print(f"\n{BOLD}{YELLOW}{'─'*50}{RESET}")
    print(f"{BOLD}{YELLOW} {title}{RESET}")
    print(f"{BOLD}{YELLOW}{'─'*50}{RESET}")


def print_kv(key: str, value, indent=2):
    pad = " " * indent
    if isinstance(value, dict):
        print(f"{pad}{CYAN}{key}:{RESET}")
        for k, v in value.items():
            print(f"{pad}  {DIM}{k}{RESET}: {v}")
    else:
        print(f"{pad}{CYAN}{key}:{RESET} {value}")


# ─────────────────────────────────────────────
# Detectors
# ─────────────────────────────────────────────

def detect_jwt(cookie: str) -> dict | None:
    """
    JWT: three Base64URL segments separated by '.'
    Header and payload must be JSON containing 'alg'/'typ'.
    """
    parts = cookie.split(".")
    if len(parts) != 3:
        return None

    header_bytes = b64_decode_safe(parts[0])
    payload_bytes = b64_decode_safe(parts[1])
    if not header_bytes or not payload_bytes:
        return None

    header = try_json(header_bytes)
    payload = try_json(payload_bytes)
    if not header or not payload:
        return None
    if "alg" not in header:
        return None

    result = {
        "type": "JWT (JSON Web Token)",
        "confidence": "High",
        "algorithm": header.get("alg", "?"),
        "token_type": header.get("typ", "?"),
        "header": header,
        "payload": payload,
        "signature": parts[2],
        "notes": [],
    }

    if "none" in header.get("alg", "").lower():
        result["notes"].append("⚠️ Algorithm 'none' — no signature, possible bypass!")
    if "exp" in payload:
        result["notes"].append(f"Expires: {fmt_ts(payload['exp'])}")
    if "iat" in payload:
        result["notes"].append(f"Issued at: {fmt_ts(payload['iat'])}")
    if "nbf" in payload:
        result["notes"].append(f"Not valid before: {fmt_ts(payload['nbf'])}")

    return result


def detect_flask(cookie: str) -> dict | None:
    """
    Flask/itsdangerous session: <b64_payload>.<timestamp>.<hmac>
    Payload is JSON, optionally zlib-compressed.
    """
    parts = cookie.split(".")
    if len(parts) < 2:
        return None

    raw = parts[0]
    # Flask may compress with zlib (leading '.')
    compressed = raw.startswith(".")
    if compressed:
        raw = raw[1:]

    decoded = b64_decode_safe(raw)
    if not decoded:
        return None

    payload_bytes = decoded
    if compressed:
        try:
            payload_bytes = zlib.decompress(decoded)
        except Exception:
            return None

    payload = try_json(payload_bytes)
    if payload is None:
        return None

    if "alg" in payload:  # Probably a JWT
        return None

    return {
        "type": "Flask Session Cookie (itsdangerous)",
        "confidence": "High",
        "compressed": compressed,
        "payload": payload,
        "raw_signature": ".".join(parts[1:]),
        "notes": [
            "Signed with HMAC-SHA1 (not encrypted by default)",
            "Use flask-unsign for brute-force: flask-unsign --wordlist rockyou.txt --cookie '<cookie>'",
        ],
    }


def detect_laravel(cookie: str) -> dict | None:
    """
    Laravel: Base64 → JSON with keys 'iv', 'value', 'mac'.
    """
    decoded = b64_decode_safe(cookie)
    if not decoded:
        return None

    obj = try_json(decoded)
    if not obj:
        return None

    if not all(k in obj for k in ("iv", "value", "mac")):
        return None

    return {
        "type": "Laravel Session (encrypted)",
        "confidence": "High",
        "cipher": "AES-256-CBC",
        "mac_algo": "HMAC-SHA256",
        "iv": obj.get("iv"),
        "value": obj.get("value", "")[:40] + "...",
        "mac": obj.get("mac", "")[:40] + "...",
        "notes": [
            "Encrypted with APP_KEY — you need the key to decrypt",
            "Vulnerable to padding oracle attacks on older implementations",
        ],
    }


def detect_django(cookie: str) -> dict | None:
    """
    Django signed cookie: <value>:<timestamp>:<signature>
    Or b64:b64:signature format separated by ':'.
    """
    if ":" not in cookie:
        return None

    parts = cookie.split(":")
    if len(parts) < 3:
        return None

    return {
        "type": "Django Signed Cookie",
        "confidence": "Medium",
        "value": parts[0],
        "timestamp": parts[1] if len(parts) > 1 else "?",
        "signature": parts[-1],
        "notes": [
            "Signed with HMAC + SECRET_KEY",
            "Use django-cookie-signer for analysis",
        ],
    }


def detect_pipe_signed(cookie: str) -> dict | None:
    """
    Custom pipe-separated signed cookies: value|timestamp|hmac
    """
    if "|" not in cookie:
        return None

    parts = cookie.split("|")
    if len(parts) < 2:
        return None

    return {
        "type": "Pipe-separated signed cookie",
        "confidence": "Medium",
        "parts": parts,
        "notes": [
            "Common pattern: value|timestamp|HMAC",
            "Check whether the HMAC uses MD5/SHA1/SHA256",
        ],
    }


def detect_base64(cookie: str) -> dict | None:
    """Standard or URL-safe Base64 that decodes to readable text."""
    decoded = b64_decode_safe(cookie)
    if not decoded:
        return None

    # Filter noise — majority of characters should be printable
    printable = sum(32 <= b < 127 for b in decoded)
    if printable / len(decoded) < 0.7:
        return None

    text = decoded.decode("utf-8", errors="replace")
    obj = try_json(decoded)

    return {
        "type": "Base64" + (" → JSON" if obj else " (plain text)"),
        "confidence": "High",
        "decoded_text": text[:200],
        "decoded_json": obj,
        "notes": ["No signature or encryption — freely modifiable"] if not obj else [],
    }


def detect_hex(cookie: str) -> dict | None:
    """Pure hexadecimal string."""
    clean = cookie.lower().replace(" ", "").replace("0x", "")
    if not re.fullmatch(r"[0-9a-f]+", clean) or len(clean) % 2 != 0 or len(clean) < 8:
        return None

    raw = bytes.fromhex(clean)
    text = raw.decode("utf-8", errors="replace")
    obj = try_json(raw)

    return {
        "type": "Hexadecimal",
        "confidence": "Medium",
        "bytes": len(raw),
        "decoded_text": text[:200],
        "decoded_json": obj,
        "notes": [],
    }


def detect_url_encoded(cookie: str) -> dict | None:
    """Cookie with URL encoding (%XX)."""
    if "%" not in cookie:
        return None

    try:
        decoded = unquote(cookie)
        if decoded == cookie:
            return None
        return {
            "type": "URL-encoded",
            "confidence": "High",
            "decoded": decoded[:200],
            "notes": [],
        }
    except Exception:
        return None


def detect_asp_viewstate(cookie: str) -> dict | None:
    """ASP.NET ViewState or __EVENTVALIDATION."""
    decoded = b64_decode_safe(cookie)
    if not decoded or len(decoded) < 4:
        return None

    # ViewState starts with bytes 0xFF 0x01
    if decoded[:2] == b"\xff\x01":
        return {
            "type": "ASP.NET ViewState",
            "confidence": "High",
            "length": len(decoded),
            "notes": [
                "Use ysoserial.net to generate gadgets if MAC is not present",
                "Check whether __VIEWSTATEMAC is enabled",
            ],
        }
    return None


def detect_php_serialized(cookie: str) -> dict | None:
    """PHP serialized object (Base64 or plain)."""
    candidates = [cookie]
    decoded = b64_decode_safe(cookie)
    if decoded:
        try:
            candidates.append(decoded.decode("utf-8", errors="ignore"))
        except Exception:
            pass

    php_pattern = re.compile(r'^[aOsbiN]:\d*:')
    for c in candidates:
        if php_pattern.match(c):
            return {
                "type": "PHP Serialized Object",
                "confidence": "High",
                "raw": c[:100],
                "notes": [
                    "⚠️ Possible PHP Object Injection (POI)",
                    "Use phpggc to generate gadget chains",
                ],
            }
    return None


DETECTORS = [
    ("JWT", detect_jwt),
    ("Flask", detect_flask),
    ("Laravel", detect_laravel),
    ("PHP Serialized", detect_php_serialized),
    ("ASP.NET", detect_asp_viewstate),
    ("Django", detect_django),
    ("Pipe-signed", detect_pipe_signed),
    ("Hex", detect_hex),
    ("URL-encoded", detect_url_encoded),
    ("Base64", detect_base64),
]


# ─────────────────────────────────────────────
# Result presentation
# ─────────────────────────────────────────────

def display_result(info: dict):
    tipo = info.get("type", "Unknown")
    conf = info.get("confidence", "?")
    color = GREEN if "High" in conf else YELLOW if "Medium" in conf else RED

    print_section(f"Type: {tipo}")
    print(f"  {BOLD}Confidence:{RESET} {color}{conf}{RESET}\n")

    skip = {"type", "confidence", "notes"}
    for k, v in info.items():
        if k in skip or v is None:
            continue
        if isinstance(v, dict):
            print(f"  {CYAN}{k}:{RESET}")
            print("  " + json.dumps(v, indent=4, ensure_ascii=False, default=str)
                  .replace("\n", "\n  "))
        elif isinstance(v, list):
            print(f"  {CYAN}{k}:{RESET}")
            for item in v:
                print(f"    • {item}")
        else:
            label = str(v)
            if len(label) > 120:
                label = label[:120] + "..."
            print(f"  {CYAN}{k}:{RESET} {label}")

    notes = info.get("notes", [])
    if notes:
        print(f"\n  {BOLD}{MAGENTA}Notes / Attack vectors:{RESET}")
        for note in notes:
            print(f"  {MAGENTA}→{RESET} {note}")


def analyze(cookie: str):
    banner()
    print(f"{DIM}Cookie (first 80 chars):{RESET}")
    print(f"  {cookie[:80]}{'...' if len(cookie) > 80 else ''}\n")
    print(f"  Total length: {len(cookie)} characters")

    results = []
    for name, detector in DETECTORS:
        try:
            info = detector(cookie)
            if info:
                results.append(info)
        except Exception:
            pass

    if not results:
        print_section("Result")
        print(f"  {RED}Could not identify the cookie type.{RESET}")
        print(f"  {DIM}It might be encrypted, proprietary, or use an unknown encoding.{RESET}")
        return

    for info in results:
        display_result(info)

    print(f"\n{DIM}{'═'*50}{RESET}")
    print(f"{DIM}Detections found: {len(results)}{RESET}\n")


# ─────────────────────────────────────────────
# Entrypoint
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Detect and decode cookie types (JWT, Flask, Laravel, etc.)"
    )
    parser.add_argument("-c", "--cookie", help="Cookie value to analyze")
    parser.add_argument("-f", "--file", help="File containing cookies (one per line)")
    args = parser.parse_args()

    if args.file:
        with open(args.file) as fh:
            for line in fh:
                cookie = line.strip()
                if cookie:
                    print(f"\n{'═'*60}")
                    analyze(cookie)
        return

    if args.cookie:
        analyze(args.cookie)
        return

    # Interactive mode
    banner()
    print(f"{DIM}Interactive mode. Type 'q' to quit.{RESET}\n")
    while True:
        try:
            cookie = input(f"{BOLD}Cookie >{RESET} ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting...")
            break
        if cookie.lower() in ("q", "quit", "exit"):
            break
        if not cookie:
            continue
        analyze(cookie)


if __name__ == "__main__":
    main()
