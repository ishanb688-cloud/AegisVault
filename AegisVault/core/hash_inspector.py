"""Strict parsing and contextual identification for authorised offline records."""
import re


_HEX = re.compile(r"^[0-9a-fA-F]+$")


def identify_hash(value: str) -> dict:
    value = value.strip()
    if re.fullmatch(r"[0-9a-fA-F]{64}", value):
        return {
            "algorithm": "SHA-256",
            "verifiable": True,
            "risk": "high",
            "note": "Fast unsalted digest; unsuitable for password storage.",
        }
    if value.startswith("$argon2id$"):
        return {"algorithm": "Argon2id", "verifiable": False, "risk": "lower",
                "note": "Memory-hard password hash; verification adapter is not enabled in this release."}
    if value.startswith("$argon2i$"):
        return {"algorithm": "Argon2i", "verifiable": False, "risk": "lower",
                "note": "Memory-hard password hash; verification adapter is not enabled in this release."}
    if value.startswith("$argon2d$"):
        return {"algorithm": "Argon2d", "verifiable": False, "risk": "moderate",
                "note": "Argon2d is not recommended for password storage; verification is not enabled."}
    if value.startswith("$y$"):
        return {"algorithm": "yescrypt", "verifiable": False, "risk": "lower",
                "note": "Memory-hard password hash; verification adapter is not enabled in this release."}
    if value.startswith("$6$"):
        return {"algorithm": "SHA-512-crypt", "verifiable": False, "risk": "moderate",
                "note": "Adaptive salted hash; verification adapter is not enabled in this release."}
    if value.startswith("$5$"):
        return {"algorithm": "SHA-256-crypt", "verifiable": False, "risk": "moderate",
                "note": "Adaptive salted hash; verification adapter is not enabled in this release."}
    if value.startswith("$1$"):
        return {"algorithm": "MD5-crypt", "verifiable": False, "risk": "high",
                "note": "Legacy password hash; verification adapter is not enabled in this release."}
    if re.match(r"^\$2[aby]\$\d{2}\$", value):
        return {"algorithm": "bcrypt", "verifiable": False, "risk": "lower",
                "note": "Adaptive password hash; verification adapter is not enabled in this release."}
    if re.fullmatch(r"[0-9a-fA-F]{32}", value):
        return {"algorithm": "MD5 or NTLM (ambiguous)", "verifiable": False, "risk": "high",
                "note": "A raw 32-character hexadecimal digest is ambiguous without source context."}
    if re.fullmatch(r"[0-9a-fA-F]{40}", value):
        return {"algorithm": "SHA-1", "verifiable": False, "risk": "high",
                "note": "Fast unsalted digest; unsuitable for password storage."}
    if re.fullmatch(r"[0-9a-fA-F]{128}", value):
        return {"algorithm": "SHA-512", "verifiable": False, "risk": "high",
                "note": "Fast unsalted digest; unsuitable for password storage."}
    return {"algorithm": "Unknown", "verifiable": False, "risk": "unknown",
            "note": "Unsupported or malformed format; manual review required."}


def _safe_username(value: str, position: int) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", value).strip()
    return (cleaned or f"record-{position}")[:80]


def parse_record(line: str, position: int) -> dict | None:
    """Parse a raw digest, Linux shadow line, or Windows SAM text-export line."""
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None

    parts = raw.split(":")

    # SAM format supplies source context: username:RID:LM:NT:...
    # The fourth field is specifically the NT hash, not an ambiguous raw MD5.
    if (
        len(parts) >= 4
        and parts[1].isdigit()
        and re.fullmatch(r"[0-9a-fA-F]{32}", parts[3] or "")
    ):
        username = _safe_username(parts[0], position)
        digest = parts[3]
        info = {
            "algorithm": "NTLM",
            "verifiable": False,
            "risk": "high",
            "note": "NTLM is a fast unsalted password hash; verification is not enabled in this release.",
        }
        return {"username": username, "source": "Windows SAM offline export",
                "status": "parsed", "hash": digest, "hash_info": info}

    # Linux /etc/shadow format: username:password_hash:...
    if len(parts) >= 2:
        username = _safe_username(parts[0], position)
        digest = parts[1].strip()
        if digest in ("", "!", "!!", "*", "x") or digest.startswith("!"):
            return {"username": username, "source": "Linux shadow export",
                    "status": "locked", "hash": None, "hash_info": None}
        source = "Linux shadow export"
    else:
        username = f"record-{position}"
        digest = raw
        source = "Raw digest"

    info = identify_hash(digest)
    status = "parsed" if info["algorithm"] != "Unknown" else "unrecognized"
    return {"username": username, "source": source, "status": status,
            "hash": digest if status == "parsed" else None, "hash_info": info}
