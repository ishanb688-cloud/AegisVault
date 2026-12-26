import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

from app import app
from core.dictionary_engine import generate_candidates
from core.hash_inspector import identify_hash, parse_record

client = TestClient(app)


def test_health_and_security_headers():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "online"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"


def test_unified_sha256_match_is_redacted():
    secret = "LabPass123!"
    digest = hashlib.sha256(secret.encode()).hexdigest()
    response = client.post("/api/assessment", json={
        "records": [f"labuser:{digest}:20000:0:99999:7:::"],
        "candidate_words": [secret],
        "include_common_candidates": False,
    })
    assert response.status_code == 200
    payload = response.json()
    item = payload["findings"][0]
    assert item["verification"]["status"] == "verified_match"
    assert item["verification"]["match"] is None
    assert item["verification"]["match_redacted"] is True
    assert item["password_quality"]["length"] == len(secret)
    assert digest not in response.text
    assert secret not in response.text


def test_unmatched_candidate_does_not_claim_strong():
    digest = hashlib.sha256(b"not-in-list").hexdigest()
    response = client.post("/api/assessment", json={
        "records": [f"labuser:{digest}:20000:0:99999:7:::"],
        "candidate_words": ["different"],
        "include_common_candidates": False,
    })
    item = response.json()["findings"][0]
    assert item["verification"]["status"] == "not_found_in_candidates"
    assert item["password_quality"] is None
    assert "does not mean the password is strong" in response.json()["report"]


def test_sam_source_context_identifies_ntlm():
    response = client.post("/api/assessment", json={
        "records": [
            "student:1001:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::"
        ],
        "include_common_candidates": False,
    })
    item = response.json()["findings"][0]
    assert item["hash_info"]["algorithm"] == "NTLM"
    assert item["verification"]["status"] == "not_verified"


def test_raw_32_character_digest_remains_ambiguous():
    info = identify_hash("8846f7eaee8fb117ad06bdd830b7586c")
    assert info["algorithm"] == "MD5 or NTLM (ambiguous)"


def test_locked_linux_account_is_not_testable():
    response = client.post("/api/assessment", json={
        "records": ["student:!$y$j9T$locked:20000:0:99999:7:::"]
    })
    item = response.json()["findings"][0]
    assert item["verification"]["status"] == "not_testable"
    assert item["hash_info"]["algorithm"] == "Locked / unavailable"


def test_unrecognized_record_does_not_echo_digest():
    marker = "sensitive-unknown-digest-value"
    response = client.post("/api/assessment", json={
        "records": [f"student:{marker}:20000:0:99999:7:::"],
        "include_common_candidates": False,
    })
    item = response.json()["findings"][0]
    assert item["status"] == "unrecognized"
    assert item["verification"]["status"] == "not_verified"
    assert marker not in response.text


def test_validation_errors_do_not_echo_submitted_secrets():
    marker = "DO_NOT_ECHO_THIS_CANDIDATE"
    response = client.post("/api/assessment", json={
        "records": ["x"] * 101,
        "candidate_words": [marker],
    })
    assert response.status_code == 422
    assert marker not in response.text
    assert '"input"' not in response.text


def test_username_control_characters_are_removed():
    parsed = parse_record(
        "student\nforged:5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8:20000:0:99999:7:::",
        1,
    )
    assert parsed["username"] == "studentforged"
    assert "\n" not in parsed["username"]


def test_comment_lines_are_skipped_and_counted():
    response = client.post("/api/assessment", json={
        "records": ["# synthetic comment", "labuser:" + hashlib.sha256(b"demo").hexdigest()],
        "candidate_words": ["demo"],
        "include_common_candidates": False,
    })
    assert response.status_code == 200
    assert response.json()["summary"]["records_received"] == 2
    assert response.json()["summary"]["records"] == 1
    assert response.json()["summary"]["skipped_records"] == 1


def test_request_limits_are_enforced():
    too_many = client.post("/api/assessment", json={"records": ["x"] * 101})
    too_long = client.post("/api/assessment", json={"records": ["x" * 8193]})
    too_many_candidates = client.post("/api/assessment", json={
        "records": ["user:" + hashlib.sha256(b"x").hexdigest()],
        "candidate_words": ["x"] * 5001,
    })
    assert too_many.status_code == 422
    assert too_long.status_code == 422
    assert too_many_candidates.status_code == 422


def test_dictionary_generation_is_deterministic_and_bounded():
    first = generate_candidates(["Alice"], ["custom"], include_common=True, limit=50)
    second = generate_candidates(["Alice"], ["custom"], include_common=True, limit=50)
    assert first == second
    assert len(first) <= 50
    assert len(first) == len(set(first))


def test_published_synthetic_demo_fixture_is_reproducible():
    fixture = Path(__file__).parents[1] / "examples" / "synthetic_sha256_digest.txt"
    digest = fixture.read_text(encoding="utf-8").strip()
    response = client.post("/api/assessment", json={
        "records": [digest],
        "candidate_words": ["AegisVault-Synthetic-Demo-2026!"],
        "include_common_candidates": False,
    })
    assert response.status_code == 200
    item = response.json()["findings"][0]
    assert item["verification"]["status"] == "verified_match"
    assert item["verification"]["match"] is None
    assert item["verification"]["match_redacted"] is True
    assert "AegisVault-Synthetic-Demo-2026!" not in response.text
