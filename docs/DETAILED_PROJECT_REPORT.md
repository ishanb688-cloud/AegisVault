# AegisVault — Detailed Project Report

**Project:** AegisVault  
**Version:** 1.1.0  
**Category:** Credential-security assessment and authorised lab auditing  
**Live demo:** https://aegisvault-ygvv.onrender.com/  
**Source code:** https://github.com/ishanb688-cloud/AegisVault  
**Prepared by:** Ishan Bhat  
**Institution:** Chanakya University

---

## 1. Executive summary

AegisVault is a browser-accessible credential-security assessment tool intended for controlled, authorised laboratory data. It accepts supplied hash records and candidate strings, identifies supported hash formats, performs verification for raw SHA-256 records, evaluates the quality of a verified candidate, and presents a structured assessment report.

The deployed demonstration uses synthetic data. It does not extract credentials from a device, access a visitor's accounts, or perform live credential collection. The current implementation verifies raw SHA-256 only. Other recognised formats may be identified or classified, but are not verified by the current engine.

## 2. Problem statement

Security learners and authorised auditors need a controlled way to understand how exposed password hashes can be assessed, how candidate verification works, and how findings can be documented. A useful lab tool should make the workflow understandable, avoid exposing recovered plaintext unnecessarily, and clearly communicate what it can and cannot verify.

AegisVault addresses this learning and demonstration need through a web interface connected to a Python API. It separates input handling, hash-format recognition, candidate verification, password-quality analysis, and report presentation.

## 3. Objectives

- Provide a simple web interface for submitting authorised hash records and candidate strings.
- Support a repeatable synthetic demonstration without using real credentials.
- Identify supported and unsupported hash formats.
- Verify candidate strings against raw SHA-256 digests.
- Avoid returning matched plaintext in the assessment response.
- Summarise records processed, skipped or unrecognised, candidate count, and verified matches.
- Present findings in a report that can be exported as text or printed/saved as PDF.
- Keep the implementation and its limitations transparent.

## 4. Main features

### 4.1 Hash record input and identification
The interface accepts hash records. The backend parses the supplied records and classifies recognised formats. Identification is not the same as verification: recognising a format does not mean the system can test candidates against it.

### 4.2 Candidate set management
The user can load the fixed synthetic demonstration candidate or generate a fresh synthetic candidate set. The fresh-set workflow calculates the SHA-256 digest of a generated candidate and loads the corresponding digest into the hash input. This makes the demonstration deterministic in outcome while varying the generated sample data. The generated strings are synthetic test values, not real user passwords.

### 4.3 Candidate verification
For supported raw SHA-256 records, the verification engine hashes each candidate using SHA-256 over UTF-8 encoded text and compares the resulting digest with the supplied digest using a constant-time comparison function. A match is reported as a verified match. A non-match means only that the candidate was not present in the tested candidate set; it does not prove that the original password is strong or unrecoverable.

### 4.4 Password-quality analysis
When a candidate is verified, the application evaluates its password-quality characteristics and includes the resulting assessment in the findings. This analysis is a quality indicator, not a guarantee that a password is secure against every attack.

### 4.5 Assessment summary and report
The API returns an assessment status and summary information such as records received, records processed, skipped or unrecognised records, verified matches, candidate count, and elapsed time. The frontend presents the result in the report module. The report can be exported as text; the PDF workflow uses the browser print dialog, where the user can choose Save as PDF.

## 5. How the system works

1. **Open the deployed application.** The user visits the HTTPS demo website.
2. **Choose synthetic input.** The user loads the fixed demo set or generates a fresh synthetic candidate set.
3. **Prepare hash input.** For the fresh demo, the frontend computes the SHA-256 digest of the first generated candidate and places that digest in the hash input.
4. **Submit an assessment.** The frontend sends the records and candidate strings to the FastAPI assessment endpoint as JSON.
5. **Validate and process.** The backend validates the request, parses records, identifies supported formats, and constructs the candidate list.
6. **Verify supported records.** For raw SHA-256, each candidate is UTF-8 encoded, hashed, and compared with the supplied digest.
7. **Redact matched plaintext.** The assessment response does not return the matched plaintext; the response uses a null match value and a redaction indicator.
8. **Build findings and report.** The backend produces a summary and report data. The frontend displays the result and enables export.

## 6. Architecture and technology

### Frontend
- HTML for page structure.
- CSS for layout and visual styling.
- JavaScript for interface interactions, synthetic sample generation, SHA-256 digest preparation, API requests, and report export controls.
- Web Crypto API for browser-side SHA-256 digest generation in the fresh synthetic demo workflow.

### Backend
- Python.
- FastAPI for HTTP routes and request handling.
- Pydantic-backed request validation through FastAPI models.
- Python hashlib for SHA-256 digest calculation.
- hmac.compare_digest for digest comparison.
- Pytest for automated tests.

### Deployment and source management
- GitHub stores the source code and automated test workflow.
- GitHub Actions installs dependencies, checks inline JavaScript syntax, and runs the Python test suite.
- Render hosts the public FastAPI application over HTTPS.

## 7. API overview

### Health endpoint
**GET** `/api/health`

Returns the service status, product name, and application version. It is intended as a deployment health check.

### Assessment endpoint
**POST** `/api/assessment`

Accepts a JSON body containing:
- `records`: supplied hash records.
- `candidate_words`: candidate strings to test.
- `include_common_candidates`: whether the configured common-candidate option should be included.

The endpoint returns an assessment status, summary, verification findings, and report information. Matched plaintext is redacted from the response.

## 8. Security and privacy controls

The application includes request-size limits, input validation, response handling that avoids echoing sensitive candidate values in validation errors, and response security headers including:
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Permissions-Policy` disabling camera, microphone, and geolocation access
- `Cache-Control: no-store`

The public demonstration is intended for synthetic data. Users should not submit real password databases, credential exports, or personal secrets to the public demo.

## 9. Testing and validation

The project includes automated backend tests and a CI workflow. The latest recorded GitHub Actions run for the fresh synthetic demo update completed successfully, with JavaScript syntax validation passing and **13 Python tests passing**. The deployed health endpoint was also checked and returned online status for AegisVault version 1.1.0.

A successful test suite does not establish that every possible input or deployment environment is defect-free. The deployed application should be smoke-tested after material changes.

## 10. Current limitations

- Only raw SHA-256 candidate verification is implemented.
- NTLM and adaptive password-hashing formats are not verified by the current engine.
- Hash-format identification must not be represented as support for cracking or verification.
- The tool does not extract credentials from operating systems, browsers, networks, or user devices.
- The public demo is not a multi-tenant production credential-management service.
- The current project should not be represented as having enterprise authentication, tenant isolation, or encrypted persistent storage unless those capabilities are separately implemented and verified.
- A candidate not found in the tested list is not proof that the password is strong.

## 11. Ethical use

AegisVault is designed for authorised security education and lab assessment. Use it only with synthetic data or records for which you have explicit permission to conduct an assessment. Do not upload real credentials to the public demonstration.

## 12. Conclusion

AegisVault demonstrates an end-to-end web-based security assessment workflow: controlled input, hash-format handling, supported SHA-256 candidate verification, password-quality analysis, result redaction, and report generation. Its main value is a transparent, testable learning tool with a public synthetic-data demonstration. The documented limitations define the boundary of the current implementation and provide a basis for future development.

---

**Submission note:** This report describes the implemented version 1.1.0. Features not implemented or not verified are explicitly identified as limitations rather than presented as completed capabilities.
