# CYBERNEX: Local Lab Assessment Desk

A defensive educational dashboard built with Flask, SQLite, HTML, CSS, JavaScript, and ReportLab. Save passive response-header reviews, import an OWASP ZAP JSON/XML report generated separately in an authorized lab, prioritize findings, review history, and download PDF reports.

**The dashboard does not execute ZAP, contact targets, crawl, scan, submit payloads, or exploit vulnerabilities.** Target URLs are restricted to loopback hostnames/IPs and are stored only as scope labels. Findings and scores are triage aids, not proof of exploitability or compliance.

## Requirements and Setup

Python 3.9+ and pip.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q
```

## Run the dashboard

```bash
flask --app app.main run --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. Assessment history resides in a local SQLite database, excluded from version control.

## System architecture

```mermaid
flowchart LR
 A[Pasted response headers] --> C[Flask assessment dashboard]
 B[Existing JSON or XML report] --> C
 C --> D[Loopback scope validation]
 D --> E[Rule analysis and report normalization]
 E --> F[Risk triage]
 F --> G[(SQLite)]
 G --> H[ReportLab PDF export]
```

The application is a report-review prototype; it does not invoke a scanner or make target requests. The supplied synthetic report fixtures provide a self-contained demonstration.

## Dashboard Workflow

1. Enter a descriptive assessment name and local target URL (`localhost`, `127.0.0.1`, or loopback IPv6 only).
2. Confirm authorization. For a passive header review, paste response headers copied from the local lab. For ZAP results, upload an existing JSON/XML report no larger than 2 MB.
3. Review normalized severity, evidence, remediation, score, and local SQLite history.
4. Download a PDF report from the selected assessment or a history row.

Report import redacts common authorization, cookie, token, and secret patterns from stored finding text and removes URL query strings/fragments. Avoid placing secrets in report exports in the first place.

## Safe Demonstration

1. Start the local dashboard as described above. No separate target application is needed for the sample demonstration.
2. In the header-review form, use assessment name `Local header demo`, target `http://localhost:3000`, paste the sample below, and tick the authorization confirmation. This sample is deliberately complete and should produce no findings:

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'
Strict-Transport-Security: max-age=31536000
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Set-Cookie: lab-session=example; Secure; HttpOnly; SameSite=Lax
```

3. To demonstrate prioritized findings without scanning anything, submit only `Content-Type: text/html` as the headers. The app will report missing controls and store the review locally.
4. To demonstrate report import, select `tests/fixtures/zap_sample.json` or `tests/fixtures/zap_sample.xml`, set the local target to `http://localhost:3000`, and confirm authorization. The JSON fixture demonstrates Critical, High, Medium, Low, and Informational categories; fixture data is synthetic and does not claim that Juice Shop has those exact findings.
5. Open a saved review, download its PDF, and confirm that the history page lists each saved assessment.

No target request is made during these dashboard demonstrations. The fixture files are synthetic test data, not a record of a real assessment.

## Rules and Risk Model

Header checks cover Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, Referrer-Policy, frame protections, and cookie Secure/HttpOnly/SameSite flags. Imported ZAP severity maps to priority points: Critical 25, High 15, Medium 8, Low 3, Informational 0. Total priority points are capped at 100. Score bands are Low 0-15, Moderate 16-39, High 40-69, Critical 70-100; for imported assessments, the displayed band is never lower than the highest individual finding severity.

## Tests and Evaluation

```bash
pytest -q
```

The suite covers realistic header rules, every severity/risk band, remediation availability, cookie privacy, loopback target validation, valid JSON/XML fixtures, malformed and entity-bearing report rejection, secret and external-URL redaction, SQLite history, authorization, route errors, and PDF downloads for multiple saved assessments. For project evaluation, compare ZAP report imports with ZAP's own alert list, confirm severity/evidence/remediation are retained, verify secret redaction, and document that accuracy depends on the separately generated report. False positives, false negatives, scanner coverage, and framework limitations should be reported explicitly.

See [PROJECT_PROPOSAL.md](PROJECT_PROPOSAL.md) for proposal details and the ethical scope.

## Remaining Limitations

- This dashboard does not run OWASP ZAP or perform active or passive target discovery; it only analyzes pasted headers and imports an existing report.
- Imported findings are accepted as user-supplied scanner output; report parsing does not independently verify whether a finding is accurate or exploitable.
- Severity mapping, secret redaction, and header checks are intentionally bounded heuristics and can miss custom formats or secrets.
- The app has no user accounts or multi-user authorization system. The checkbox is an explicit operator confirmation, not identity verification or proof of permission.
- SQLite and Flask's development server are for a local learning environment, not a production or shared deployment.
- Real scanner operation is outside the scope of this repository. The tests use synthetic fixtures.
