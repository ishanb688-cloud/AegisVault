# AegisVault — submission demonstration

This walkthrough uses one deliberately public synthetic test credential. It is not a real account and must not be reused as a password.

## 1. Run locally

From PowerShell:

```powershell
cd AegisVault\AegisVault
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app:app --reload --port 8000
```

Open:

- Application: http://127.0.0.1:8000
- API documentation: http://127.0.0.1:8000/docs
- Health check: http://127.0.0.1:8000/api/health

## 2. Run a controlled synthetic assessment

In the interactive API documentation, open POST /api/assessment and use this request:

```json
{
  "records": [
    "4a808c417b87e425488e7e128c7d796dad3ee79b6a4bbcf3ef308e307de23b70"
  ],
  "candidate_words": [
    "AegisVault-Synthetic-Demo-2026!"
  ],
  "include_common_candidates": false
}
```

The digest is SHA-256 of the public synthetic demonstration string "AegisVault-Synthetic-Demo-2026!". It is a test fixture, not a real account credential.

Expected result:

- Assessment status: completed
- One verified candidate match.
- The response sets match to null and match_redacted to true.
- Password quality indicators are generated only after a candidate has actually matched.

The plaintext candidate should not appear in the response or report.

## 3. Run automated tests

Open a second PowerShell window:

```powershell
cd AegisVault\AegisVault
.\.venv\Scripts\python.exe -m pytest -v
```

The GitHub Actions workflow also runs the test suite and checks the inline frontend JavaScript syntax on pushes and pull requests.

## 4. Explain the current scope honestly

- Hash formats can be identified without necessarily being verified.
- Candidate verification currently supports raw SHA-256 only.
- Windows SAM-style text exports are parsed with source context; NTLM verification is not enabled.
- The application does not extract credentials from live systems.
- Failure to find a candidate does not prove that a password is strong.
- Authentication, tenant isolation and encrypted persistent storage are not yet implemented.

## 5. Safe demonstration rule

Use only this synthetic fixture or another dataset created specifically for the demonstration. Never paste real employee passwords, password hashes, Linux shadow files, Windows SAM exports, or client credential dumps into a public deployment.
