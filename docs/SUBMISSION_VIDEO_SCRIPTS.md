# AegisVault — Submission Video Scripts

These are speaking guides, not evidence that a video has been recorded. Replace bracketed details with facts from your actual internship before recording. Do not claim features that are not in the deployed version.

---

# 1. Project explanation video (suggested 4–6 minutes)

## Opening (20 seconds)
Hello, I am Ishan Bhat from Chanakya University. This is my project, AegisVault, a web-based credential-security assessment tool designed for authorised lab data and synthetic demonstrations.

## Problem and purpose (40 seconds)
Password hashes are often encountered during security audits and learning exercises. It is important to understand how candidate verification works, what a hash-format identifier tells us, and how findings can be documented safely. AegisVault provides a controlled workflow for demonstrating these concepts without collecting credentials from a visitor's device or accounts.

## Demonstrate the application (2–3 minutes)
First, I will open the deployed application. The demo is intended for synthetic data only.

I can load the fixed synthetic candidate set, or generate a fresh synthetic set. When I generate a fresh set, the frontend calculates the SHA-256 digest for one generated candidate and loads the corresponding digest into the hash input. This allows the demo to show a reproducible match while the sample candidate set changes.

Next, I will run the assessment. The browser sends the hash record and candidate strings to the FastAPI backend. The backend validates the request, parses the record, and performs verification for supported raw SHA-256 input. It hashes each candidate and compares the result with the supplied digest.

The report shows the assessment summary and findings. The application redacts matched plaintext in the API response rather than returning the recovered candidate. I can then export the report as text or use the browser print dialog to save it as a PDF.

## Explain the technology (45–60 seconds)
The frontend uses HTML, CSS, and JavaScript. The browser's Web Crypto API is used to prepare the digest for the fresh synthetic demonstration. The backend is built with Python and FastAPI. SHA-256 processing uses Python's hashlib library, and digest comparison uses hmac.compare_digest. Pytest is used for automated tests, and GitHub Actions runs the test workflow. The application is deployed on Render.

## Be transparent about scope (30 seconds)
An important limitation is that the current verification engine supports raw SHA-256 only. Other hash formats may be identified, but they are not verified by this version. A candidate not found in the tested set does not prove that a password is strong. The public demo should only be used with synthetic data or data that the user is authorised to assess.

## Closing (15 seconds)
That is AegisVault: a controlled credential-security assessment workflow with candidate verification, result redaction, and report generation. Thank you for watching.

---

# 2. Internship experience and feedback video (suggested 2–3 minutes)

**Important:** Personalise the bracketed lines. Do not invent the internship provider, mentor, dates, tasks, or feedback.

Hello, I am Ishan Bhat, and I would like to share my experience during my internship.

During this internship, I worked on AegisVault, a credential-security assessment project. My goal was to take the project from an idea to a working web application that could be demonstrated online.

One of my biggest learning experiences was understanding how to divide a project into frontend, backend, validation, security logic, testing, and deployment. I worked with Python and FastAPI on the backend, HTML, CSS, and JavaScript on the frontend, and GitHub and Render for source control, automated testing, and deployment.

I also learned that building a security tool is not just about making a feature work. It is equally important to define its scope, validate inputs, avoid exposing sensitive values, test expected and unexpected cases, and explain limitations honestly. For example, AegisVault currently verifies raw SHA-256 records only, so I made sure not to describe unsupported hash formats as verified.

A challenge I faced was [describe one genuine technical challenge you personally faced and how you solved it]. I learned [describe the specific lesson].

My feedback about the internship is [give your genuine feedback about guidance, learning material, communication, project reviews, and areas for improvement]. One thing that helped me most was [specific real example]. One suggestion I would give is [constructive suggestion, if any].

Overall, this experience helped me improve my practical development skills, debugging approach, testing habits, and understanding of responsible cybersecurity work.

Thank you.

---

## Recording checklist
- Record the project explanation while showing the actual live site; do not use a mock interface.
- Show one fresh synthetic set, run the assessment, and open the report.
- Do not display real passwords, credential dumps, API keys, or private account data.
- Record the internship feedback video in your own words and fill in the genuine personal details.
- Upload both videos to a platform that provides public or evaluator-accessible HTTPS links.
- Test each link in a private/incognito browser window before submitting.
