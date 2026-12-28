import pytest

from app.analyzer import HeaderInputError, analyze_headers, parse_headers


def test_parses_case_insensitive_headers_and_duplicate_values():
    parsed = parse_headers("HTTP/1.1 200 OK\nContent-Type: text/html\ncontent-type: application/json\n")
    assert parsed["content-type"] == ["text/html", "application/json"]


def test_missing_security_headers_create_prioritized_findings():
    report = analyze_headers("Content-Type: text/html")
    findings = {finding["id"]: finding for finding in report["findings"]}
    assert "CSP-001" in findings
    assert "TLS-001" in findings
    assert report["score"] > 0
    assert report["risk_level"] in {"Low", "Moderate", "High", "Critical"}


def test_passive_header_findings_have_expected_severity_and_actionable_remediation():
    report = analyze_headers("Set-Cookie: session=fixture-secret")
    findings = {finding["id"]: finding for finding in report["findings"]}
    expected = {
        "CSP-001": "High",
        "TLS-001": "Medium",
        "MIME-001": "Low",
        "REF-001": "Low",
        "FRAME-001": "Medium",
        "COOKIE-SECURE": "Medium",
        "COOKIE-HTTPONLY": "Medium",
        "COOKIE-SAMESITE": "Low",
    }
    for finding_id, severity in expected.items():
        assert findings[finding_id]["severity"] == severity
        assert findings[finding_id]["points"] > 0
        assert findings[finding_id]["remediation"]
    assert "fixture-secret" not in repr(report)


def test_realistic_safe_response_has_no_findings():
    response = """HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'
Strict-Transport-Security: max-age=31536000
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Set-Cookie: lab-session=redacted-example; Secure; HttpOnly; SameSite=Lax
"""
    report = analyze_headers(response, "Local Juice Shop header sample")
    assert report["assessment_name"] == "Local Juice Shop header sample"
    assert report["findings"] == []
    assert report["risk_level"] == "Low"


@pytest.mark.parametrize("headers,expected", [
    ("Content-Security-Policy: default-src 'self'\nStrict-Transport-Security: max-age=31536000\nX-Content-Type-Options: nosniff\nReferrer-Policy: no-referrer\nContent-Security-Policy: frame-ancestors 'none'", "Low"),
    ("", "Moderate"),
    ("Set-Cookie: a=1", "High"),
    ("Set-Cookie: a=1\nSet-Cookie: b=2", "Critical"),
])
def test_passive_analyzer_risk_bands(headers, expected):
    assert analyze_headers(headers)["risk_level"] == expected


def test_secure_headers_and_cookie_flags_reduce_findings():
    response = """Content-Security-Policy: default-src 'self'; frame-ancestors 'none'
Strict-Transport-Security: max-age=31536000
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Set-Cookie: session=secret; Secure; HttpOnly; SameSite=Lax
"""
    report = analyze_headers(response)
    assert report["findings"] == []
    assert report["score"] == 0


def test_cookie_values_are_not_echoed_in_findings():
    report = analyze_headers("Set-Cookie: session=super-secret")
    rendered = repr(report)
    assert "super-secret" not in rendered
    assert "COOKIE-SECURE" in rendered


def test_rejects_malformed_and_oversized_input():
    with pytest.raises(HeaderInputError):
        parse_headers("not a header")
    with pytest.raises(HeaderInputError):
        parse_headers("A: " + ("x" * 16_384))


