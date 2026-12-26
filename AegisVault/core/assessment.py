"""Single orchestration path for bounded, authorised offline assessments."""
import time

from fastapi import APIRouter

from .dictionary_engine import generate_candidates
from .hash_inspector import parse_record
from .models import AssessmentRequest
from .report import build_report
from .strength_analyzer import analyze_password
from .verification import verify_candidates

router = APIRouter(prefix="/api", tags=["Assessment"])


@router.post("/assessment")
def create_assessment(request: AssessmentRequest):
    started = time.perf_counter()
    candidates = generate_candidates(
        seed_words=[],
        supplied=request.candidate_words,
        include_common=request.include_common_candidates,
    )
    findings = []

    for index, line in enumerate(request.records, start=1):
        parsed = parse_record(line, index)
        if parsed is None:
            continue

        if parsed["status"] == "locked":
            parsed["hash_info"] = {
                "algorithm": "Locked / unavailable",
                "risk": "unknown",
                "note": "No usable password hash is present in this record.",
            }
            parsed["verification"] = {
                "status": "not_testable",
                "match": None,
                "attempts": 0,
                "reason": "The account has no usable hash in the supplied export.",
            }
            parsed["password_quality"] = None
        else:
            verification_input = dict(parsed["hash_info"])
            if parsed.get("hash") is not None:
                verification_input["digest"] = parsed["hash"]
            verification = verify_candidates(verification_input, candidates)
            matched_candidate = verification.get("match")
            parsed["password_quality"] = (
                analyze_password(matched_candidate) if matched_candidate is not None else None
            )
            # A match is evidence for the operator, but never return the plaintext candidate.
            verification["match_redacted"] = matched_candidate is not None
            verification["match"] = None
            parsed["verification"] = verification

        parsed.pop("hash", None)
        findings.append(parsed)

    elapsed = time.perf_counter() - started
    report_text = build_report(findings, len(candidates), elapsed)
    return {
        "status": "completed",
        "summary": {
            "records_received": len(request.records),
            "records": len(findings),
            "skipped_records": len(request.records) - len(findings),
            "unrecognized_records": sum(item["status"] == "unrecognized" for item in findings),
            "verified_matches": sum(
                item["verification"]["status"] == "verified_match" for item in findings
            ),
            "candidate_count": len(candidates),
            "elapsed_seconds": round(elapsed, 6),
        },
        "findings": findings,
        "report": report_text,
    }
