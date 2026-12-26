import hashlib

from fastapi.testclient import TestClient

from app import app
from core.dictionary_engine import generate_candidates

client = TestClient(app)


def test_health():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "online"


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


def test_ntlm_is_identified_but_not_verified():
    response = client.post("/api/assessment", json={
        "records": ["student:1001:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::"],
        "include_common_candidates": False,
    })
    item = response.json()["findings"][0]
    assert item["hash_info"]["algorithm"] == "MD5 or NTLM (ambiguous)"
    assert item["verification"]["status"] == "not_verified"


def test_locked_linux_account():
    response = client.post("/api/assessment", json={
        "records": ["student:!$y$j9T$locked:20000:0:99999:7:::"]
    })
    item = response.json()["findings"][0]
    assert item["verification"]["status"] == "not_testable"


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
