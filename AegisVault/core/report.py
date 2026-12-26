"""Evidence-based human-readable audit report."""
from datetime import datetime, timezone


def build_report(findings: list[dict], candidate_count: int, elapsed: float) -> str:
    matched = sum(x["verification"]["status"] == "verified_match" for x in findings)
    unrecognized = sum(x["status"] == "unrecognized" for x in findings)
    lines = [
        "AEGISVAULT — CREDENTIAL SECURITY ASSESSMENT",
        f"Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        "Scope: authorised offline records supplied by the operator.",
        "",
        "SUMMARY",
        f"Records processed: {len(findings)}",
        f"Verified candidate matches: {matched}",
        f"Unrecognized records: {unrecognized}",
        f"Candidates tested per supported digest: up to {candidate_count}",
        f"Elapsed seconds: {elapsed:.6f}",
        "",
        "FINDINGS",
    ]
    for item in findings:
        lines.append(
            f"- {item['username']} | {item['hash_info']['algorithm']} | "
            f"{item['verification']['status']}"
        )
        lines.append(f"  {item['hash_info']['note']}")
        if item.get("password_quality"):
            lines.append(f"  Password quality: {item['password_quality']['rating']}")
            lines.extend(f"  Issue: {issue}" for issue in item["password_quality"]["issues"])
        elif item["verification"]["status"] == "not_found_in_candidates":
            lines.append("  No password-strength conclusion: tested candidates did not match.")
        elif item["verification"]["status"] == "not_verified":
            lines.append("  No verification conclusion: this hash format has no enabled verifier.")
    lines += [
        "",
        "RECOMMENDATIONS",
        "- Prefer Argon2id for new password storage, using a maintained implementation.",
        "- Migrate fast unsalted hashes such as MD5, SHA-1, NTLM and raw SHA-256.",
        "- Use unique passwords, a password manager and multi-factor authentication.",
        "",
        "LIMITATIONS",
        "- Candidate verification currently supports raw SHA-256 only.",
        "- NTLM and several adaptive hash formats are identified but not verified.",
        "- Hash identification is not equivalent to password recovery.",
        "- Not found in the tested candidate list does not mean the password is strong.",
        "- Password quality indicators are heuristic and not a measurement of true randomness.",
        "- This tool does not connect to or extract credentials from live systems.",
        "- Use synthetic data for demonstrations and do not submit real credential exports to a public instance.",
    ]
    return "\n".join(lines)
