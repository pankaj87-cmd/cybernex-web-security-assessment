"""Passive security-header analysis for user-supplied HTTP response text."""

from typing import Dict, List, Tuple
import re

MAX_INPUT_LENGTH = 16_384
MAX_HEADER_LINES = 100
MAX_LINE_LENGTH = 4_096
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

SEVERITY_POINTS = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3, "Info": 0}


class HeaderInputError(ValueError):
    """Raised when supplied response headers exceed supported input rules."""


def parse_headers(raw_headers: str) -> Dict[str, List[str]]:
    """Parse header lines without making any network requests."""
    if len(raw_headers) > MAX_INPUT_LENGTH:
        raise HeaderInputError("Input is too large (maximum 16 KB).")

    parsed: Dict[str, List[str]] = {}
    lines = raw_headers.splitlines()
    if len(lines) > MAX_HEADER_LINES:
        raise HeaderInputError("Too many lines (maximum 100).")

    for line_number, line in enumerate(lines, start=1):
        if len(line) > MAX_LINE_LENGTH:
            raise HeaderInputError("A header line is too long (maximum 4 KB).")
        line = line.strip()
        if not line or line.upper().startswith("HTTP/"):
            continue
        if ":" not in line:
            raise HeaderInputError("Line {} is not a valid header.".format(line_number))
        name, value = line.split(":", 1)
        name = name.strip()
        if not _HEADER_NAME.fullmatch(name):
            raise HeaderInputError("Line {} has an invalid header name.".format(line_number))
        parsed.setdefault(name.lower(), []).append(value.strip())

    return parsed


def analyze_headers(raw_headers: str, assessment_name: str = "Manual assessment") -> dict:
    """Return a deterministic risk summary from pasted response headers."""
    headers = parse_headers(raw_headers)
    findings = []

    def add(rule_id: str, title: str, severity: str, evidence: str, remediation: str) -> None:
        findings.append({
            "id": rule_id,
            "title": title,
            "severity": severity,
            "points": SEVERITY_POINTS[severity],
            "evidence": evidence,
            "remediation": remediation,
        })

    if "content-security-policy" not in headers:
        add("CSP-001", "Content Security Policy is not present", "High",
            "No Content-Security-Policy header was supplied.",
            "Define a restrictive Content-Security-Policy, starting with default-src 'self', and test it in report-only mode before enforcement.")

    if "strict-transport-security" not in headers:
        add("TLS-001", "HTTP Strict Transport Security is not present", "Medium",
            "No Strict-Transport-Security header was supplied.",
            "For HTTPS-only sites, configure Strict-Transport-Security with an appropriate max-age. Include subdomains only when they are ready for HTTPS.")

    if "x-content-type-options" not in headers or not any(
        value.lower() == "nosniff" for value in headers.get("x-content-type-options", [])
    ):
        add("MIME-001", "MIME sniffing protection is missing or incorrect", "Low",
            "X-Content-Type-Options was absent or was not set to nosniff.",
            "Set X-Content-Type-Options: nosniff and serve accurate Content-Type values.")

    if "referrer-policy" not in headers:
        add("REF-001", "Referrer Policy is not present", "Low",
            "No Referrer-Policy header was supplied.",
            "Set a policy such as strict-origin-when-cross-origin, choosing behavior that fits the application.")

    csp_values = headers.get("content-security-policy", [])
    has_frame_ancestors = any(re.search(r"(?:^|;)\s*frame-ancestors\s+", value, re.IGNORECASE) for value in csp_values)
    x_frame_values = [value.strip().lower() for value in headers.get("x-frame-options", [])]
    has_x_frame_options = any(value in ("deny", "sameorigin") for value in x_frame_values)
    if not has_frame_ancestors and not has_x_frame_options:
        add("FRAME-001", "Clickjacking protection is not evident", "Medium",
            "Neither a CSP frame-ancestors directive nor a recognized X-Frame-Options value was supplied.",
            "Set Content-Security-Policy frame-ancestors to the required trusted origins. X-Frame-Options can provide legacy-browser compatibility.")

    cookies = headers.get("set-cookie", [])
    for cookie_number, cookie in enumerate(cookies, start=1):
        parts = [part.strip() for part in cookie.split(";")]
        attributes = {part.split("=", 1)[0].strip().lower() for part in parts[1:] if part}
        prefix = "Cookie {}".format(cookie_number)
        if "secure" not in attributes:
            add("COOKIE-SECURE", "Cookie is missing the Secure attribute", "Medium",
                "{} was supplied without Secure; cookie values are not included in this report.".format(prefix),
                "Set Secure on cookies that should only travel over HTTPS.")
        if "httponly" not in attributes:
            add("COOKIE-HTTPONLY", "Cookie is missing the HttpOnly attribute", "Medium",
                "{} was supplied without HttpOnly; cookie values are not included in this report.".format(prefix),
                "Set HttpOnly when client-side scripts do not need to read the cookie.")
        if not any(attribute.startswith("samesite") for attribute in attributes):
            add("COOKIE-SAMESITE", "Cookie is missing the SameSite attribute", "Low",
                "{} was supplied without SameSite; cookie values are not included in this report.".format(prefix),
                "Set an appropriate SameSite value, commonly Lax, and validate any cross-site workflows.")

    score = min(100, sum(finding["points"] for finding in findings))
    if score >= 70:
        risk_level = "Critical"
    elif score >= 40:
        risk_level = "High"
    elif score >= 16:
        risk_level = "Moderate"
    else:
        risk_level = "Low"

    return {
        "assessment_name": assessment_name.strip()[:120] or "Manual assessment",
        "score": score,
        "risk_level": risk_level,
        "finding_count": len(findings),
        "findings": findings,
        "method": "Passive analysis of user-supplied response headers only. No network requests were made.",
    }
