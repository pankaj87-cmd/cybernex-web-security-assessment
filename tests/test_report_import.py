import json
from pathlib import Path

import pytest

from app.report_import import ReportImportError, parse_zap_report, validate_local_target


def test_target_validation_accepts_only_loopback_metadata():
    assert validate_local_target("http://localhost:3000/") == "http://localhost:3000"
    assert validate_local_target("http://127.0.0.1:8080/app") == "http://127.0.0.1:8080/app"
    assert validate_local_target("http://[::1]:3000") == "http://[::1]:3000"
    for target in ("https://example.com", "http://192.168.1.2", "file:///tmp/demo", "http://localhost/?x=1"):
        with pytest.raises(ValueError):
            validate_local_target(target)


def test_json_import_normalizes_severity_and_redacts_evidence_secrets():
    report = {"site": [{"alerts": [{"alert": "Cookie issue", "riskdesc": "High (3)",
        "desc": "Description", "solution": "Set secure flags", "cweid": "100",
        "instances": [{"uri": "http://localhost:3000/path?token=abc", "param": "session",
                       "evidence": "Set-Cookie: session=verysecret"}]}]}]}
    findings = parse_zap_report("zap.json", json.dumps(report).encode())
    assert findings[0]["severity"] == "High"
    assert findings[0]["url"] == "http://localhost:3000/path"
    assert "verysecret" not in repr(findings)


def test_xml_import_and_size_validation():
    xml = b"""<OWASPZAPReport><site><alerts><alertitem><Alert>Missing header</Alert><Risk>Medium</Risk><Desc>Details</Desc><Solution>Configure it</Solution><Instance><URI>http://localhost:3000/</URI><Evidence>header absent</Evidence></Instance></alertitem></alerts></site></OWASPZAPReport>"""
    findings = parse_zap_report("zap.xml", xml)
    assert findings[0]["title"] == "Missing header"
    assert findings[0]["severity"] == "Medium"
    with pytest.raises(ReportImportError):
        parse_zap_report("zap.xml", b"x" * (2_000_000 + 1))


def test_local_json_fixture_covers_every_severity_and_redacts_secrets():
    fixture = Path(__file__).parent / "fixtures" / "zap_sample.json"
    findings = parse_zap_report("zap_sample.json", fixture.read_bytes())
    assert [item["severity"] for item in findings] == [
        "Critical", "High", "Medium", "Low", "Informational"
    ]
    assert [item["points"] for item in findings] == [25, 15, 8, 3, 0]
    assert all(item["solution"] for item in findings)
    assert "fixture-secret" not in repr(findings)
    assert "?" not in findings[1]["url"]


def test_imported_external_urls_are_not_retained_and_unexpected_text_is_safe():
    report = {"site": [{"alerts": [{"alert": 7, "riskdesc": 3, "desc": None,
        "solution": 42, "instances": [{"uri": "https://outside.example/private?token=abc"}]}]}]}
    finding = parse_zap_report("zap.json", json.dumps(report).encode())[0]
    assert finding["url"] == "[non-local URL omitted]"
    assert finding["title"] == "7"
    assert finding["severity"] == "High"
    assert finding["solution"] == "42"


def test_local_xml_fixture_and_ipv6_urls():
    fixture = Path(__file__).parent / "fixtures" / "zap_sample.xml"
    findings = parse_zap_report("zap_sample.xml", fixture.read_bytes())
    assert len(findings) == 1
    assert findings[0]["severity"] == "Medium"
    assert findings[0]["url"] == "http://localhost:3000/account"
    ipv6 = {"site": [{"alerts": [{"alert": "IPv6 sample", "riskcode": 0,
        "instances": [{"uri": "http://[::1]:3000/"}]}]}]}
    assert parse_zap_report("zap.json", json.dumps(ipv6).encode())[0]["url"] == "http://[::1]:3000/"


@pytest.mark.parametrize("filename,content", [
    ("report.json", b"not-json"),
    ("report.json", b"[]"),
    ("report.json", b'{"site": [null]}'),
    ("report.txt", b"{}"),
    ("report.xml", b"<broken>"),
    ("report.xml", b'<!DOCTYPE x [<!ENTITY secret "expanded">]><x>&secret;</x>'),
])
def test_malformed_or_unsafe_report_formats_are_rejected(filename, content):
    with pytest.raises(ReportImportError):
        parse_zap_report(filename, content)
