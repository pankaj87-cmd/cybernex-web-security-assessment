# Project Proposal: Automated Web Application Security Assessment Framework

## Abstract

This project develops a safety-first dashboard for authorized security assessment in a controlled local lab. It analyzes manually supplied response headers and imports reports generated separately by OWASP ZAP, identifies and prioritizes supported findings including reported XSS and configuration issues, stores assessment history in SQLite, and creates downloadable PDF reports. The dashboard itself does not probe targets.

## Problem Statement

Learners and small teams need a repeatable way to review findings from a controlled test environment, understand remediation, prioritize work, retain history, and share reports. A student dashboard must also make authorization and scope explicit and avoid silently initiating scans against arbitrary targets.

## Goal and Objectives

The goal is to prototype a report-oriented web security posture assessment framework. Objectives:

- Parse bounded user-supplied HTTP response headers and ZAP JSON/XML report exports.
- Restrict target scope labels to loopback addresses and require an authorization confirmation.
- Explain each finding with evidence and remediation guidance, preserving imported XSS and configuration findings.
- Calculate a transparent, capped priority score and qualitative risk band.
- Store assessments and history in SQLite and generate downloadable PDF reports.
- Provide self-contained synthetic fixtures and evaluation guidance.

## Scope

The dashboard checks Content-Security-Policy presence and frame-ancestors, Strict-Transport-Security presence, X-Content-Type-Options, Referrer-Policy, X-Frame-Options, and Secure, HttpOnly, and SameSite cookie attributes. It also imports bounded ZAP JSON/XML report exports created separately. Reports redact common secret patterns.

## Out of Scope

No app-driven target URL fetching, crawling, port scanning, authentication attempts, payload submission, exploit verification, brute force, vulnerability exploitation, ZAP invocation, or automated interaction with third-party systems. This prototype does not claim to establish exploitability, compliance, or complete application security.

## Architecture

- **Flask presentation layer:** serves the dashboard, local target metadata fields, header analysis, and report import/download routes.
- **Analyzer module:** parses supplied header text and evaluates deterministic rules without network access.
- **ZAP import module:** parses bounded JSON/XML, normalizes severity and fields, strips URL query data, and redacts common secrets.
- **SQLite storage:** persists assessment name, loopback scope, source, score, normalized findings, and timestamp.
- **ReportLab:** generates downloadable PDF summaries with evidence and remediation.
- **Jinja templates, CSS, and JavaScript:** provide the dashboard, review history, and responsive interactions.
- **Tests:** exercise rules, parsing, target validation, import bounds, redaction, persistence, routes, and PDF output.

## Methodology

1. Define explicit rules with stable identifiers, severity, evidence, and remediation.
2. Parse only bounded header text, normalizing names case-insensitively.
3. Compute priority points by summing configured severity weights and capping the total at 100.
4. Map the score to a risk band: Low (0-15), Moderate (16-39), High (40-69), or Critical (70-100).
5. Normalize imported ZAP severities and preserve bounded evidence/remediation text after redaction.
6. Store the assessment and export a PDF report.
7. Compare imported data with synthetic reference fixtures and document interpretation limitations.

The score is a triage aid, not a calibrated probability of compromise. Users should interpret findings in application context.

## Ethical and Legal Safeguards

Use the tool only for systems and response data the operator is authorized to assess. The initial implementation has no network-scanning feature. Input length and line counts are bounded. Header values, including cookie values, are not retained in process state beyond a request and are excluded from findings. Avoid pasting secrets into shared or hosted deployments. Before any future active testing feature, require explicit scope, authorization records, rate limits, and a separate safety review.

## Milestones

1. **Requirements and safety scope:** define allowed inputs and prohibited behavior. (Complete)
2. **Passive analyzer and ZAP report importer:** implement checks, parser boundaries, redaction, scoring, and tests. (Implemented)
3. **Flask dashboard and persistence:** add local target metadata, SQLite history, and findings view. (Implemented)
4. **PDF reporting:** generate a remediation-oriented downloadable report. (Implemented)
5. **Evaluation:** compare synthetic fixture imports, document parsing limits and conduct usability review.

## Evaluation Plan

- Unit tests verify case-insensitive parsing, duplicate headers, loopback-only scope, report bounds, redaction, risk mapping, and persistence.
- Route tests verify dashboard, header assessment, ZAP import, and PDF responses.
- Compare imported alerts to provided synthetic fixtures and record counts by severity; import validation is not scanner accuracy testing.
- Manually review PDF escaping, responsive layout, remediation clarity, and report contents for secret leakage.
- Document false positives, false negatives, scanner coverage, limitations, and that results depend on the separately executed ZAP assessment.
