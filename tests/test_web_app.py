import io
import json
from pathlib import Path

import pytest

from app.main import create_app


@pytest.fixture

def client(tmp_path):
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-key",
        "DATABASE": str(tmp_path / "assessments.sqlite3"),
    })
    return app.test_client()


def test_dashboard_and_authorized_header_assessment(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"Review response headers" in response.data
    payload = {
        "assessment_name": "Local header review",
        "target_url": "http://localhost:3000",
        "headers": "Content-Type: text/html",
        "authorized": "yes",
    }
    saved = client.post("/assess-headers", data=payload, follow_redirects=True)
    assert saved.status_code == 200
    assert b"Local header review" in saved.data
    assert b"Pasted response headers" in saved.data


def test_rejects_external_target_and_missing_authorization(client):
    response = client.post("/assess-headers", data={
        "assessment_name": "Out of scope",
        "target_url": "https://example.org",
        "headers": "A: b",
        "authorized": "yes",
    }, follow_redirects=True)
    assert b"Only localhost or a loopback IP address" in response.data
    assert b"Out of scope" not in response.data

    response = client.post("/assess-headers", data={
        "assessment_name": "No consent",
        "target_url": "http://localhost:3000",
        "headers": "A: b",
    }, follow_redirects=True)
    assert b"Confirm that you are authorized" in response.data


def test_invalid_header_input_is_reported_without_persisting(client):
    response = client.post("/assess-headers", data={
        "assessment_name": "Malformed headers",
        "target_url": "http://localhost:3000",
        "headers": "not-a-header",
        "authorized": "yes",
    }, follow_redirects=True)
    assert b"Line 1 is not a valid header" in response.data
    assert b"Malformed headers" not in response.data
    assert b"0 stored" in response.data


def test_import_zap_report_persists_findings_and_pdf(client):
    report = {"site": [{"alerts": [{
        "alert": "Reflected XSS",
        "riskdesc": "High (3)",
        "desc": "Example finding description",
        "solution": "Encode untrusted output",
        "instances": [{"uri": "http://localhost:3000/search?q=test", "param": "q", "evidence": "test-value"}],
    }]}]}
    response = client.post("/import-zap", data={
        "assessment_name": "Lab ZAP import",
        "target_url": "http://localhost:3000",
        "authorized": "yes",
        "report": (io.BytesIO(json.dumps(report).encode()), "zap.json"),
    }, content_type="multipart/form-data", follow_redirects=True)
    assert response.status_code == 200
    assert b"Reflected XSS" in response.data
    assert b">High risk<" in response.data

    dashboard = client.get("/")
    assert b"Lab ZAP import" in dashboard.data
    pdf_link = b"/assessment/1/pdf"
    assert pdf_link in dashboard.data
    pdf = client.get(pdf_link.decode("ascii"))
    assert pdf.status_code == 200
    assert pdf.mimetype == "application/pdf"
    assert pdf.data.startswith(b"%PDF")


def test_import_route_rejects_external_scope_and_invalid_report(client):
    response = client.post("/import-zap", data={
        "assessment_name": "Out of scope",
        "target_url": "http://10.0.0.2",
        "authorized": "yes",
        "report": (io.BytesIO(b"{}"), "zap.json"),
    }, content_type="multipart/form-data", follow_redirects=True)
    assert b"Only localhost or a loopback IP address" in response.data


def test_invalid_import_and_missing_import_authorization_are_handled(client):
    response = client.post("/import-zap", data={
        "target_url": "http://localhost:3000",
        "report": (io.BytesIO(b"not-json"), "bad.json"),
    }, content_type="multipart/form-data", follow_redirects=True)
    assert response.status_code == 200
    assert b"Confirm that you are authorized" in response.data

    response = client.post("/import-zap", data={
        "assessment_name": "Bad JSON",
        "target_url": "http://localhost:3000",
        "authorized": "yes",
        "report": (io.BytesIO(b"not-json"), "bad.json"),
    }, content_type="multipart/form-data", follow_redirects=True)
    assert b"The JSON report is invalid" in response.data
    assert b"Bad JSON" not in response.data


def test_multiple_assessments_are_persisted_and_each_pdf_downloads(client):
    headers = """Content-Security-Policy: default-src 'self'; frame-ancestors 'none'
Strict-Transport-Security: max-age=31536000
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Set-Cookie: lab=example; Secure; HttpOnly; SameSite=Lax"""
    first = client.post("/assess-headers", data={
        "assessment_name": "Header fixture",
        "target_url": "http://localhost:3000",
        "headers": headers,
        "authorized": "yes",
    }, follow_redirects=True)
    assert b"Header fixture" in first.data

    fixture = Path(__file__).parent / "fixtures" / "zap_sample.xml"
    imported = client.post("/import-zap", data={
        "assessment_name": "XML fixture",
        "target_url": "http://127.0.0.1:3000",
        "authorized": "yes",
        "report": (io.BytesIO(fixture.read_bytes()), "zap_sample.xml"),
    }, content_type="multipart/form-data", follow_redirects=True)
    assert b"XML fixture" in imported.data
    history = client.get("/")
    assert b"2 stored" in history.data
    assert b"Header fixture" in history.data
    assert b"XML fixture" in history.data

    for assessment_id in (1, 2):
        pdf = client.get("/assessment/{}/pdf".format(assessment_id))
        assert pdf.status_code == 200
        assert pdf.mimetype == "application/pdf"
        assert pdf.data.startswith(b"%PDF")
        assert pdf.headers["Content-Disposition"].startswith("attachment;")
    assert client.get("/assessment/999/pdf").status_code == 404
