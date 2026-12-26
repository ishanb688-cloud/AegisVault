# Security policy

## Intended use

AegisVault is an offline-first educational credential-security assessment tool. Use it only with synthetic data, your own lab data, or credential exports covered by explicit written authorisation and a defined assessment scope.

## Data handling

- Do not submit real credential databases, password dumps, or personal password lists to the public demonstration or any third-party hosted instance.
- Treat password hashes as sensitive data. Hashes can be attacked offline and must not be treated as anonymous.
- Prefer local execution on a machine controlled by the assessment owner.
- Do not commit credential exports, generated personal wordlists, reports containing plaintext, .env files, or customer data.
- Remove temporary input files after an assessment and protect any reports that contain account identifiers.

## Current security limitations

This release is a project demonstration, not a production-ready multi-tenant service.

- The assessment API does not yet implement user authentication or organisation-level access control.
- The application does not yet provide encrypted persistent storage or tenant isolation.
- Candidate verification currently supports raw SHA-256 only.
- Other formats may be identified but are not necessarily verifiable.
- A failed candidate search is not evidence that a password is strong.
- The tool does not extract credentials from live operating systems.

Do not expose an unauthenticated instance to the public internet for real credential assessments.

## Reporting a vulnerability

For a private report, contact the repository owner through the contact details on the GitHub profile. Do not include real passwords, password hashes, or customer data in a public issue.
