# AegisVault — Detailed Project Report

**Project:** AegisVault — Credential Security & Offline Audit Suite  
**Release:** 1.1.0  
**Author:** Ishan Bhat  
**Live deployment:** https://aegisvault-ygvv.onrender.com/  
**Source repository:** https://github.com/ishanb688-cloud/AegisVault

## 1. Project overview

AegisVault is a browser-based application for authorised, offline credential-security assessments. It accepts password-hash records or supported text-export lines supplied by an operator, identifies their likely format, tests a bounded candidate list against supported hashes, analyses password-quality indicators only after a candidate is verified, and generates a human-readable report.

The project is intended to help a security reviewer understand the format and potential risk of supplied credential records in a controlled audit. It does not connect to target machines, extract credentials from live systems, or access user accounts.

## 2. Problem statement

Password hashes in authorised security exports are not always easy to interpret. Different formats use different structures and verification algorithms. Merely recognising a hash format does not mean a tool can correctly test candidate passwords against it.

AegisVault addresses this by separating record parsing, hash-format identification, candidate preparation, supported verification, result redaction, and report generation into a repeatable workflow. It also communicates when a format is recognised but cannot currently be verified.

## 3. Objectives

- Provide a usable web interface for controlled credential-audit workflows.
- Parse raw digest values and supported Linux/Windows text-export record shapes.
- Identify common hash formats and report whether verification is available.
- Prepare a bounded, de-duplicated candidate list.
- Verify candidate matches for raw SHA-256 digests in the current release.
- Avoid returning matched plaintext candidates in assessment results.
- Present findings, recommendations, and limitations in an exportable report.
- Demonstrate the workflow with synthetic data.

## 4. How it works

1. **Input and validation:** The operator submits authorised offline records and candidate strings. Pydantic request models reject blank entries, unexpected fields, and values outside configured limits.
2. **Record parsing:** The hash inspector handles raw digest strings, Linux shadow-style lines, and Windows SAM-style text-export lines. Blank/comment lines are skipped, and locked entries are marked not testable.
3. **Hash identification:** The inspector recognises formats from their structure or prefix, including raw SHA-256, SHA-1, SHA-512, ambiguous MD5/NTLM-shaped values, bcrypt, Argon2 variants, yescrypt, and SHA-crypt variants.
4. **Candidate preparation:** The dictionary engine combines operator-supplied candidates with an optional small common-password list. It removes duplicates and enforces a maximum candidate count.
5. **Verification:** For raw SHA-256 only, the backend encodes each candidate as UTF-8, computes its SHA-256 digest, and compares it with the supplied digest using `hmac.compare_digest`.
6. **Quality analysis:** If a candidate is verified, the application applies heuristic checks for length, repeated characters, numeric sequences, common examples, and a theoretical character-pool entropy upper bound.
7. **Redaction:** The orchestration layer removes matched plaintext from returned findings and sets a redaction indicator.
8. **Reporting:** The application returns summary statistics and findings, builds a text report, and provides report export through the web interface. The PDF workflow uses the browser print dialog.

## 5. Architecture and technology

### Frontend
The browser interface is built with HTML, CSS, and JavaScript, with Tailwind CSS loaded through its CDN. It provides candidate-set controls, hash input, assessment interaction, result views, and report/export controls.

### Backend
The backend uses Python and FastAPI, served by Uvicorn. Pydantic validates incoming assessment requests.

### Core modules
- `app.py`: creates the FastAPI application, serves the frontend, exposes the health endpoint, mounts the assessment API, applies request-size limits, sanitises validation errors, and adds security headers.
- `core/models.py`: defines request validation and input limits.
- `core/hash_inspector.py`: parses records and identifies likely hash formats.
- `core/dictionary_engine.py`: prepares a bounded, de-duplicated candidate list.
- `core/verification.py`: implements raw SHA-256 candidate verification.
- `core/strength_analyzer.py`: calculates heuristic password-quality indicators after a verified match.
- `core/report.py`: builds the human-readable assessment report.

### Quality checks and hosting
The project uses pytest for backend tests and GitHub Actions to run tests and check inline frontend JavaScript syntax. The public application is deployed on Render.

## 6. Supported formats and current scope

| Format | Identification | Candidate verification in v1.1.0 |
|---|---|---|
| Raw SHA-256 (64 hexadecimal characters) | Yes | **Enabled** |
| SHA-1 and SHA-512 | Yes | Not enabled |
| Raw 32-character MD5/NTLM-shaped digest | Identified as ambiguous without context | Not enabled |
| NTLM in Windows SAM-style export context | Yes | Not enabled |
| bcrypt, Argon2, yescrypt, SHA-crypt variants | Yes | Not enabled |
| Unknown/malformed values | Marked unknown | Not attempted |

This distinction is important: AegisVault is not a universal password-cracking platform. In version 1.1.0, only raw SHA-256 candidate verification is implemented.

## 7. Result interpretation

- **verified_match:** one of the tested candidates produced the supplied raw SHA-256 digest.
- **not_found_in_candidates:** none of the candidates in that run matched. This does not prove that the password is strong.
- **not_verified:** the format was identified, but a verifier is not enabled for it.
- **not_testable:** the supplied record did not contain a usable hash, such as a locked account entry.
- **unrecognized:** the input did not match a recognised record or digest format.
- **match_redacted:** a candidate matched, but its plaintext value is intentionally withheld from the API response.

Password-quality ratings are heuristic indicators. The displayed theoretical entropy upper bound is based on character categories and is not a measurement of actual randomness.

## 8. Security and privacy measures

- The application is designed for authorised offline assessments and synthetic demonstrations.
- It does not connect to live systems or extract credentials.
- Request validation imposes limits: up to 100 records, 8,192 characters per record, up to 5,000 candidate strings, and 128 characters per candidate.
- Request bodies are limited to 2 MB.
- Validation errors are sanitised so submitted credential records and candidate plaintext are not echoed in error responses.
- Matched plaintext candidates are removed from returned assessment findings.
- Response headers include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a restrictive `Permissions-Policy`, and `Cache-Control: no-store`.

## 9. Limitations and responsible use

- Only raw SHA-256 candidate verification is implemented in this release.
- Recognition of NTLM, bcrypt, Argon2, SHA-1, SHA-512, yescrypt, or SHA-crypt does not mean those formats are verified.
- The application does not extract credentials from Windows or Linux systems.
- Authentication, tenant isolation, and encrypted persistent storage are not implemented in the current submission build.
- The built-in candidate list is intentionally small and is not a comprehensive dictionary.
- Failure to find a candidate does not establish that a password is secure.
- Password-quality and entropy figures are heuristic.
- The public hosted demonstration must use synthetic data only. Do not submit real employee, customer, or client credential exports.

## 10. Demonstration workflow

1. Open the deployed application: https://aegisvault-ygvv.onrender.com/
2. Load the standard synthetic demo or generate a fresh synthetic candidate set.
3. Confirm that the corresponding SHA-256 digest is loaded.
4. Run the assessment and review the result summary.
5. Open the report module and inspect the findings and limitations.
6. Export the report as text or use the browser print dialog to save it as PDF.

The synthetic sample is a public test fixture, not a real account credential and must not be reused as a password.

## 11. Conclusion

AegisVault is a focused credential-security assessment prototype that combines offline record parsing, hash-format identification, bounded candidate preparation, raw SHA-256 verification, conditional password-quality heuristics, plaintext match redaction, and report generation. Its main contribution is a structured and understandable workflow for authorised offline review, while clearly stating which formats the current release can and cannot verify.

**Project links**
- Live application: https://aegisvault-ygvv.onrender.com/
- GitHub repository: https://github.com/ishanb688-cloud/AegisVault
